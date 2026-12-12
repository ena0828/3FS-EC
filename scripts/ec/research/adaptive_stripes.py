"""Cost-aware KV prefix recovery with bounded, receipt-driven adaptation."""
from collections import Counter, defaultdict, deque
from fractions import Fraction

if __package__:
    from .exact_prefix import solve_exact
    from .prefix_queue import RepairQueue, requirements
    from .stripe_planner import StripePlanner, _timestamp
else:
    from exact_prefix import solve_exact
    from prefix_queue import RepairQueue, requirements
    from stripe_planner import StripePlanner, _timestamp


# One historical, one cumulative and one recent forecast. Fixed-share Bayes
# gives each a 1/96 floor. Allocate the remaining units by largest remainder.
_UNITS = 3 << 20
_FLOOR = _UNITS // 96


def _update(mass, likelihood):
    joint = [m * p for m, p in zip(mass, likelihood)]
    total = sum(joint)
    parts = [divmod(j * (_UNITS - 3 * _FLOOR), total) for j in joint]
    result = [q + _FLOOR for q, _ in parts]
    order = sorted(range(3), key=lambda i: -parts[i][1])
    for i in order[:_UNITS - sum(result)]:
        result[i] += 1
    return tuple(result)


def _column(cfg, name, size):
    values = cfg.get(name)
    if not isinstance(values, dict) or set(values) != {str(i) for i in range(size)}:
        raise ValueError("missing or noncanonical " + name)
    return tuple(values[str(i)] for i in range(size))


class WeightedStripePlanner(StripePlanner):
    """Use cumulative demand and calibrated durations with exact prefix weights.

    marginal_work[i] is the additional benefit of reaching node i, excluding
    its ancestors. Counts and clock boundaries follow the original planner.
    """

    def __init__(self, cfg):
        super().__init__(cfg)
        self.marginal = _column(cfg, "marginal_work", len(self.reference))
        if not all(_timestamp(w) for w in self.marginal + self.queue.cost):
            raise ValueError("invalid work or duration")

    def _solve(self, demand, confirmed, queue):
        terms = requirements(demand, self.scenarios, len(self.reference), marginal=self.marginal)
        plan = solve_exact(queue, terms, confirmed=confirmed)
        return terms, dict(**plan, predicted_ns=list(queue.cost))

    def _plan(self, demand, confirmed):
        return self._solve(demand, confirmed, self.queue)


class AdaptiveStripePlanner(WeightedStripePlanner):
    """Mix demand forecasts and share published delay samples by service_class."""

    def __init__(self, cfg):
        super().__init__(cfg)
        self.classes = _column(cfg, "service_class", len(self.reference))
        if not all(_timestamp(g) and g < 16 for g in self.classes):
            raise ValueError("invalid service class")
        self.mass = (_UNITS // 3,) * 3
        self.recent = deque(maxlen=16)
        self.counts = Counter()
        self.delays = defaultdict(lambda: deque(maxlen=4))

    def _forecasts(self, path):
        # Same denominator for all three predictors, including the empty path.
        prior = 2 * self.history[path] + 1
        all_n, last_n = 16 + self.observations, 16 + len(self.recent)
        return (prior * all_n * last_n,
                (16 * prior + self.prior_den * self.since_fault[path]) * last_n,
                (16 * prior + self.prior_den * self.counts[path]) * all_n)

    def _record(self, key):
        # Score before incorporation. Never use an arrival to predict itself.
        self.mass = _update(self.mass, self._forecasts(key))
        if len(self.recent) == self.recent.maxlen:
            self.counts[self.recent[0]] -= 1
        self.recent.append(key)
        self.counts[key] += 1
        super()._record(key)

    def _forecast(self):
        demand = {p: sum(w * v for w, v in zip(self.mass, self._forecasts(p))) for p in self.paths}
        return demand, _UNITS * self.prior_den * (16 + self.observations) * (16 + len(self.recent))

    def complete(self, stripe, now_ns):
        start = self.boundary
        super().complete(stripe, now_ns)
        # End-to-end observation includes dispatch and possible recovery, not
        # pure device service. Limit a single late receipt's influence.
        ratio = Fraction(now_ns - start, self.queue.cost[stripe])
        self.delays[self.classes[stripe]].append(max(Fraction(1, 4), min(4, ratio)))

    def _duration(self, i):
        samples = self.delays.get(self.classes[i], ())
        # Two prior observations at the calibrated rate. Round once, half up.
        value = self.queue.cost[i] * (Fraction(2) + sum(samples)) / (2 + len(samples))
        return max(1, (2 * value.numerator + value.denominator) // (2 * value.denominator))

    def _plan(self, demand, confirmed):
        durations = [self._duration(i) for i in range(len(self.reference))]
        terms, plan = self._solve(demand, confirmed, RepairQueue(durations, self.reference))
        return terms, dict(**plan, forecast_mass=list(self.mass))
