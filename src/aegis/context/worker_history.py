"""Bounded local worker observations within one supervisor instance.

Published with the existing supervisor status. Not a crash-proof audit log,
not evidence of downtime, content integrity or an unobserved process exit.
"""
from datetime import datetime, timezone
import uuid

from .safety import ContextError

MAX_EVENTS = 16
PROVIDERS = frozenset({'codex', 'claude-code', 'exports', 'claude-desktop'})
COUNTERS = {'start_attempt': 'start_attempts', 'spawned': 'spawns',
            'exit_observed': 'exits_observed'}


class WorkerHistory:
    def __init__(self):
        self._sequence = 0
        self._events = []
        self._totals = {}
        self._exit_owners = {}

    def _record(self, provider, event, *, instance=None, exit_code=None):
        if provider not in PROVIDERS or event not in COUNTERS:
            raise ContextError('Invalid local worker history metadata')
        identity_omitted = False
        if instance is not None:
            try:
                valid = type(instance) is str and str(uuid.UUID(instance)) == instance
            except (ValueError, AttributeError):
                valid = False
            if not valid:
                # Telemetry must neither serialize arbitrary strings nor change
                # the caller's original process ownership/retirement behavior.
                instance, identity_omitted = None, True
        if event == 'exit_observed' and (type(exit_code) is not int or
                                        not -(2**31) <= exit_code < 2**32):
            raise ContextError('Invalid local worker history exit observation')
        self._sequence += 1
        row = dict(sequence=self._sequence, event=event, provider=provider,
                   observed_at=datetime.now(timezone.utc).isoformat())
        if instance is not None:
            row['instance'] = instance
        if identity_omitted:
            row['identity_state'] = 'not_recorded'
        if event == 'exit_observed':
            row['exit_code'] = exit_code
        totals = self._totals.setdefault(provider, dict(start_attempts=0, spawns=0, exits_observed=0))
        totals[COUNTERS[event]] += 1
        self._events.append(row)
        del self._events[:-MAX_EVENTS]

    def start_attempt(self, provider):
        self._record(provider, 'start_attempt')

    def spawned(self, provider, instance):
        self._record(provider, 'spawned', instance=instance)
        self._exit_owners.pop(provider, None)

    def exit_observed(self, provider, instance, original_process, exit_code):
        # The caller supplies the result of its retained original Popen.poll().
        # Never infer exit from a stale/missing receipt or a PID lookup.
        if exit_code is None or self._exit_owners.get(provider) is original_process:
            return
        self._record(provider, 'exit_observed', instance=instance, exit_code=exit_code)
        self._exit_owners[provider] = original_process

    def snapshot(self):
        return dict(schema_version=1, scope='current_supervisor_instance',
                    observation_count=self._sequence,
                    dropped_events=max(0, self._sequence - MAX_EVENTS),
                    totals={key: dict(value) for key, value in self._totals.items()},
                    events=[dict(value) for value in self._events])
