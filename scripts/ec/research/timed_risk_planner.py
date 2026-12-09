"""Rank legal repairs by time-integrated prefix coverage until the last publication."""
from types import MappingProxyType

if __package__:
    from .risk_planner import RiskPlanner
else:
    from risk_planner import RiskPlanner


class TimedRiskPlanner(RiskPlanner):
    """Use frozen per-file publication durations and joint common-outage read masks."""

    def __init__(self, reference, prior_counts, *, start_ns, scenarios, repair_ns):
        super().__init__(reference, prior_counts, start_ns=start_ns, scenarios=scenarios)
        if set(repair_ns) != set(self.reference) or any(type(f) is not int for f in repair_ns):
            raise ValueError("expected a duration estimate for each candidate")
        if any(type(ns) is not int or not 0 < ns < 2**63 for ns in repair_ns.values()):
            raise ValueError("repair estimates must be positive signed-64-bit nanoseconds")
        self.repair_ns = MappingProxyType(dict(repair_ns))
        self.failed_file = None

    def _score_order(self, mixture, order):
        durations = [self.repair_ns[f] for f in order]
        if min(durations) == max(durations):
            return super()._score_order(mixture, order)
        total = sum(durations)
        count = len(order)
        healthy = set(self.completed)
        # area / mean_duration - initial_depth. The subtraction is common to
        # all orders and preserves the parent's exact score when costs coincide.
        initial = sum(self._expected_depths(mixture, healthy))
        value = initial * ((count * durations[0] - total) / total)
        for published, duration in zip(order, durations[1:]):
            healthy.add(published)
            first, second = self._expected_depths(mixture, healthy)
            value += (first + second) * (count * duration / total)
        return value

    def decide(self, now_ns):
        if self.failed_file is not None:
            raise ValueError("repair failed; revalidate before starting another plan")
        return super().decide(now_ns)

    def fail(self, file_id, now_ns):
        """Stop this plan on confirmed failure; failed files never become readable."""
        self._check_completion(file_id, now_ns)
        self.boundary = now_ns
        self.inflight = None
        self.failed_file = file_id


def make_risk_planner(reference, prior_counts, *, start_ns, scenarios, repair_ns=None):
    """Use the established equal-duration policy when cost evidence is unavailable."""
    if repair_ns is None:
        return RiskPlanner(reference, prior_counts, start_ns=start_ns, scenarios=scenarios)
    return TimedRiskPlanner(reference, prior_counts, start_ns=start_ns, scenarios=scenarios,
                            repair_ns=repair_ns)
