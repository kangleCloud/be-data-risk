"""Low-volume runtime events. Only the monitor thread updates these counters."""
from collections import Counter


SUMMARY_SECONDS = 300


class RuntimeLog:
    def __init__(self, collector_id, emit, clock, monotonic):
        self.collector_id = collector_id
        self.emit = emit
        self.clock = clock
        self.monotonic = monotonic
        self.since = monotonic()
        self.failures = {}
        self.counts = Counter()
        self.warnings = Counter()
        self.reported = set()

    def event(self, code, *, level='INFO', **fields):
        event = dict(time=self.clock(), level=level, collectorId=self.collector_id,
                     code=code, **fields)
        try:
            self.emit(event)
        except OSError:
            # A broken log sink must not interrupt a checkpoint or sample delivery.
            pass

    def transition(self, stage, error, *, target_id=None, **fields):
        """Report a failure once, and clear it only on success at the same stage."""
        key = stage, target_id
        previous = self.failures.get(key)
        if error == previous:
            if error:
                self.counts['suppressed'] += 1
            return
        if target_id is not None:
            fields['targetId'] = target_id
        if error:
            self.failures[key] = error
            self.event(error, level='WARNING', stage=stage, **fields)
        else:
            del self.failures[key]
            self.event(stage + '_RECOVERED', previousCode=previous, **fields)

    def retain_targets(self, targets):
        for key in list(self.failures):
            if key[1] is not None and key[1] not in targets:
                del self.failures[key]

    def diagnostic(self, event):
        # Quality events describe batches, not persistent health states.
        code = event['code']
        key = code, event.get('sourceId')
        self.warnings[code] += int(event.get('count', 1))
        if key in self.reported:
            self.counts['suppressed'] += 1
            return
        self.reported.add(key)
        fields = {name: event[name] for name in ('sourceId', 'count', 'recordCount', 'generation', 'offset')
                  if name in event}
        self.event(code, level='WARNING', **fields)

    def batch(self, requests, rows):
        self.counts['httpRequests'] += requests
        self.counts['httpRows'] += rows

    def sample(self, target_id, status, failure, write_error):
        self.counts[status] += 1
        if write_error:
            self.counts['writeErrors'] += 1
        if status == 'FAILED' and not failure:
            failure = 'SAMPLE_FAILED'
        self.transition('RESOURCE_PROBE', failure, target_id=target_id, status=status)
        self.transition('RESOURCE_WRITE', write_error, target_id=target_id)

    def summary(self, config_state, sources, targets):
        now = self.monotonic()
        if now - self.since < SUMMARY_SECONDS:
            return
        self.event('COLLECTION_SUMMARY', elapsedSeconds=int(now - self.since),
                   configState=config_state, sourceCount=sources, targetCount=targets,
                   httpRequests=self.counts['httpRequests'], httpRows=self.counts['httpRows'],
                   samples={s: self.counts[s] for s in ('SUCCEEDED', 'PARTIAL', 'FAILED')},
                   sampleWriteErrors=self.counts['writeErrors'], warnings=dict(self.warnings),
                   activeErrors=dict(Counter(self.failures.values())),
                   suppressed=self.counts['suppressed'])
        self.since = now
        self.counts.clear()
        self.warnings.clear()
        self.reported.clear()
