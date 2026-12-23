from datetime import datetime, timedelta
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import Mock, patch

from fakeredis import FakeRedis
from redis.exceptions import ConnectionError

from risk.config import Config, SourceConfig
from risk.monitor import MonitorRuntime
from risk.monitor_config import CONFIG_KEY, INITIALIZED_FIELD
from risk.parsing import PrivacyPolicy, SHANGHAI
from risk.resources import MetricsSnapshot, ProbeFailure
from risk.storage import StorageError


class RuntimeLogTest(TestCase):
    def setUp(self):
        self.client = FakeRedis(decode_responses=True)
        self.addCleanup(self.client.close)
        self.start_time = datetime.now(SHANGHAI).replace(second=0, microsecond=0)
        self.seconds = 0
        self.events = []
        self.client.hset(CONFIG_KEY, INITIALIZED_FIELD, self.now())

    def now(self):
        return (self.start_time + timedelta(seconds=self.seconds)).isoformat(timespec='milliseconds')

    def runtime(self, sources=(), **kwargs):
        config = Config(sources, PrivacyPolicy(), 65536, collector_id='c', geo_service_token='private-test-token')
        runtime = MonitorRuntime(config, self.client, clock=self.now, monotonic=lambda: self.seconds,
                                 diagnostic=self.events.append, **kwargs)
        self.addCleanup(runtime.close)
        return runtime

    def codes(self):
        return [event['code'] for event in self.events]

    def target(self, interval):
        self.client.hset(CONFIG_KEY, '1', json.dumps({
            'targetId': '1', 'type': 'LOCAL', 'enabled': True, 'collectorId': 'c',
            'intervalSeconds': interval, 'connection': None}))

    def test_start_requires_real_heartbeat_and_no_extra_ping(self):
        runtime = self.runtime()
        with patch.object(self.client, 'hset', side_effect=ConnectionError('private-test-connection')):
            with self.assertRaises(StorageError):
                runtime.start()
        self.assertEqual(self.events, [])
        with patch.object(self.client, 'ping') as ping:
            runtime.start()
            ping.assert_not_called()
        self.assertEqual(self.codes(), ['REDIS_CONNECTED', 'CONFIG_SYNCED', 'SERVICE_STARTED'])
        self.assertEqual(self.events[-1]['configState'], 'APPLIED')
        self.assertEqual(self.events[-1]['targetCount'], 0)
        self.assertEqual(self.events[-1]['time'], self.now())
        self.assertEqual(self.events[-1]['collectorId'], 'c')

    def test_missing_config_at_start_then_change_stale_and_same_config_recovery(self):
        self.client.delete(CONFIG_KEY)
        runtime = self.runtime()
        runtime.start()
        self.assertEqual(self.events[-1]['configState'], 'UNAVAILABLE')
        self.assertNotIn('CONFIG_SYNCED', self.codes())
        self.target(30)
        with patch.object(runtime.resources, 'tick', return_value=False):
            for self.seconds in (5, 10):
                runtime.tick()
            self.assertEqual(self.codes().count('CONFIG_UNAVAILABLE'), 1)
            self.client.hset(CONFIG_KEY, INITIALIZED_FIELD, self.now())
            self.seconds = 15
            runtime.tick()
            self.assertEqual(self.events[-1]['targetCount'], 1)
            self.seconds = 20
            self.client.hset(CONFIG_KEY, INITIALIZED_FIELD, self.now())
            runtime.tick()
            self.assertEqual(self.codes().count('CONFIG_SYNCED'), 1)
            self.target(60)
            self.seconds = 25
            runtime.tick()
            self.assertEqual(self.codes().count('CONFIG_SYNCED'), 2)
            with patch.object(self.client, 'hgetall', side_effect=ConnectionError('private-test-connection')):
                for self.seconds in (30, 35, 40):
                    runtime.tick()
            self.assertEqual(self.events[-1]['configState'], 'STALE')
            self.assertEqual(self.events[-1]['targetCount'], 1)
            self.seconds = 45
            runtime.tick()
        self.assertEqual(self.codes().count('CONFIG_UNAVAILABLE'), 2)
        self.assertEqual(self.codes().count('CONFIG_RECOVERED'), 2)
        self.assertEqual(self.codes()[-1], 'CONFIG_RECOVERED')
        self.assertNotIn('private-test', json.dumps(self.events))

    def test_continuous_redis_outage_reports_once_and_summarizes_until_recovery(self):
        runtime = self.runtime()
        runtime.start()
        with patch.object(self.client, 'hset', side_effect=ConnectionError('private-test-connection')):
            for self.seconds in (10, 11, 12, 299, 300, 301):
                with self.assertRaises(StorageError):
                    runtime.tick()
        self.assertEqual(self.codes()[3:], ['REDIS_UNAVAILABLE', 'COLLECTION_SUMMARY'])
        self.assertEqual(self.events[-1]['activeErrors'], {'REDIS_UNAVAILABLE': 1})
        self.assertEqual(self.events[-1]['suppressed'], 4)
        for self.seconds in (302, 303, 600):
            runtime.tick()
        self.assertEqual(self.codes()[-2:], ['REDIS_RECOVERED', 'COLLECTION_SUMMARY'])
        self.assertEqual(self.events[-1]['activeErrors'], {})
        self.assertEqual(self.events[-1]['httpRequests'], 0)
        self.assertNotIn('private-test', json.dumps(self.events))

    def test_resource_probe_and_write_recover_independently(self):
        self.target(10)
        probe = Mock()
        probe.snapshot.side_effect = [ProbeFailure('SSH_CONNECT_TIMEOUT')] * 2 + [
            MetricsSnapshot(memory_used=1, memory_total=2)] * 2
        runtime = self.runtime(local_probe=probe)
        runtime.start()
        scheduler = runtime.resources

        def sample(seconds):
            self.seconds = seconds
            runtime.tick()
            scheduler.inflight['1'][1].result(timeout=3)
            runtime.tick()

        with patch.object(self.client, 'set', side_effect=ConnectionError):
            for seconds in (0, 10, 20):
                sample(seconds)
        self.assertEqual(self.codes()[3:], ['SSH_CONNECT_TIMEOUT', 'REDIS_UNAVAILABLE', 'RESOURCE_PROBE_RECOVERED'])
        self.assertEqual(self.events[-1]['targetId'], '1')
        sample(30)
        self.assertEqual(self.codes()[-1], 'RESOURCE_WRITE_RECOVERED')
        self.client.hdel(CONFIG_KEY, '1')
        self.seconds = 300
        runtime.tick()
        self.assertEqual(self.events[-1]['samples'], {'FAILED': 2, 'PARTIAL': 2, 'SUCCEEDED': 0})
        self.assertEqual(self.events[-1]['sampleWriteErrors'], 3)
        self.assertEqual(self.events[-1]['activeErrors'], {})

    def test_removed_target_is_forgotten_without_claiming_recovery(self):
        self.target(10)
        probe = Mock()
        probe.snapshot.side_effect = ProbeFailure('SSH_CONNECT_TIMEOUT')
        runtime = self.runtime(local_probe=probe)
        runtime.start()
        runtime.tick()
        runtime.resources.inflight['1'][1].result(timeout=3)
        runtime.tick()
        self.assertEqual(self.codes()[-1], 'SSH_CONNECT_TIMEOUT')
        self.client.hdel(CONFIG_KEY, '1')
        self.seconds = 300
        runtime.tick()
        self.assertNotIn('RESOURCE_PROBE_RECOVERED', self.codes())
        self.assertEqual(self.events[-1]['activeErrors'], {})

    def test_log_sink_failure_does_not_stop_heartbeat(self):
        runtime = self.runtime()
        runtime.log.emit = Mock(side_effect=OSError())
        runtime.start()
        self.seconds = 300
        runtime.tick()
        self.assertEqual(runtime.last_status_time, 300)

    def test_idle_tick_cannot_claim_redis_recovery(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        path = Path(directory.name) / 'access.log'
        path.touch()
        runtime = self.runtime((SourceConfig('nginx', path),))
        runtime.start()
        with patch.object(runtime.store, 'heartbeat', side_effect=StorageError('REDIS_UNAVAILABLE')):
            with self.assertRaises(StorageError):
                runtime.tick()
        self.seconds = 1
        runtime.tick()
        self.assertNotIn('REDIS_RECOVERED', self.codes())
        self.seconds = 10
        runtime.tick()
        self.assertEqual(self.codes()[-1], 'REDIS_RECOVERED')

    def test_summary_counts_checkpointed_requests_not_aggregate_rows_or_retries(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        path = Path(directory.name) / 'private-test.log'
        line = json.dumps(dict(time_iso8601=self.now(), uri='/private-test-path', status=200, request_method='GET'))
        path.write_text((line + '\n') * 2 + 'invalid-json\n')
        runtime = self.runtime((SourceConfig('nginx', path),))
        runtime.start()
        while runtime.tick():
            pass
        self.seconds = 10
        with patch.object(runtime.store, 'publish', side_effect=StorageError('REDIS_UNAVAILABLE')):
            with self.assertRaises(StorageError):
                runtime.tick()
        runtime.tick()
        with path.open('a') as stream:
            stream.write('invalid-json\n')
        for self.seconds in (20, 30, 299):
            runtime.tick()
        self.assertNotIn('COLLECTION_SUMMARY', self.codes())
        self.assertEqual(self.codes().count('INVALID_JSON'), 1)
        self.seconds = 300
        runtime.tick()
        summary = self.events[-1]
        self.assertEqual(summary['code'], 'COLLECTION_SUMMARY')
        self.assertEqual((summary['httpRequests'], summary['httpRows']), (2, 1))
        self.assertEqual(summary['warnings']['INVALID_JSON'], 2)
        self.assertNotIn('private-test', json.dumps(self.events))
        self.seconds = 600
        runtime.tick()
        self.assertEqual(self.events[-1]['warnings'], {})
        self.assertEqual(self.events[-1]['httpRequests'], 0)
