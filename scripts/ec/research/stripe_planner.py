"""Order a registered batch of stripe repairs at confirmed publication boundaries."""

from collections import Counter

if __package__:
    from .prefix_queue import RepairQueue, requirements
else:
    from prefix_queue import RepairQueue, requirements


def _timestamp(value):
    # SQLite stores the publication receipt as a signed 64-bit integer.
    return type(value) is int and 0 <= value < 1 << 63


class StripePlanner:
    """Use batch-local stripe indices for the FIFO, path tree and joint read masks.

    Register the tree before dispatch, including the empty path (a request with
    no reusable registered prefix). Counts can be zero or absent. The caller
    projects incoming requests to this same tree before recording them.
    """

    def __init__(self, cfg):
        self.reference = tuple(cfg["reference"])
        size = len(self.reference)
        if not 4 <= size <= 16:
            raise ValueError("expected a batch of 4 to 16 stripes")
        costs = cfg["repair_ns"]
        if not isinstance(costs, dict) or set(costs) != {str(i) for i in range(size)}:
            raise ValueError("expected one duration per registered stripe index")
        self.queue = RepairQueue([costs[str(i)] for i in range(size)], self.reference)
        self.scenarios = tuple(cfg["scenarios"])
        if not self.scenarios or any(type(m) is not int or not 0 <= m < 1 << size for m in self.scenarios):
            raise ValueError("invalid batch-local read masks")

        self.paths = frozenset(self._path(raw) for raw in cfg["paths"])
        if (len(cfg["paths"]) != size + 1 or len(self.paths) != size + 1 or () not in self.paths
                or {p[-1] for p in self.paths if p} != set(self.reference)
                or any(p[:-1] not in self.paths for p in self.paths if p)):
            raise ValueError("expected a prefix-closed tree with one node per stripe")
        self.history = Counter()
        for raw, count in cfg["prior"]:
            path = self._path(raw)
            if path not in self.paths or path in self.history or type(count) is not int or count < 0:
                raise ValueError("invalid or duplicate historical path count")
            self.history[path] = count
        self.history_size = sum(self.history.values())
        self.prior_den = 2 * self.history_size + len(self.paths)
        self.since_fault = Counter()
        self.observations = 0
        self.boundary = cfg["start_ns"]
        if not _timestamp(self.boundary):
            raise ValueError("invalid batch start time")
        self.last_observation = None
        self.inflight = None
        self.completed = []
        self.superseded = []
        self.failed_file = None

    def _path(self, raw):
        if (not isinstance(raw, (tuple, list)) or len(raw) > len(self.reference)
                or any(type(i) is not int or not 0 <= i < len(self.reference) for i in raw)):
            raise ValueError("expected a path of registered stripe indices")
        return tuple(raw)

    def _forecast(self):
        # The past contributes 16 pseudo-requests distributed using add-half
        # smoothing. Each newly observed request then contributes one unit.
        demand = {p: 16 * (2 * self.history[p] + 1) + self.since_fault[p] * self.prior_den
                  for p in self.paths}
        return demand, (16 + self.observations) * self.prior_den

    def _plan(self, demand, confirmed):
        terms = requirements(demand, self.scenarios, len(self.reference))
        return terms, self.queue.solve(terms, confirmed=confirmed)

    def decide(self, now_ns):
        if (not _timestamp(now_ns) or now_ns != self.boundary or self.inflight is not None
                or self.failed_file is not None or len(self.completed) + len(self.superseded) == len(self.reference)):
            raise ValueError("dispatch requires the initial boundary or a confirmed publication")
        demand, denominator = self._forecast()
        if self.superseded:
            # A later revision invalidates this batch's prefix at the first old
            # stripe, even in scenarios that could initially read that stripe.
            usable = Counter()
            for path, weight in demand.items():
                length = next((i for i, stripe in enumerate(path) if stripe in self.superseded), len(path))
                usable[path[:length]] += weight
            demand = usable
        confirmed = sum(1 << i for i in self.completed)
        retired = sum(1 << i for i in self.superseded)
        terms, plan = self._plan(demand, confirmed | retired)
        self.inflight = plan["order"][0]
        return dict(**plan, selected=self.inflight, now_ns=now_ns, confirmed=confirmed,
                    completed=self.completed.copy(), superseded=self.superseded.copy(), historical_requests=self.history_size,
                    observations=self.observations, last_observation_ns=self.last_observation,
                    terms=sorted(terms.items()),
                    prediction_den=denominator * len(self.scenarios))

    def observe(self, ns, path):
        if (self.inflight is None or not _timestamp(ns) or ns < self.boundary
                or (self.last_observation is not None and ns < self.last_observation)):
            raise ValueError("request outside the open repair interval or out of order")
        key = self._path(path)
        if key not in self.paths:
            raise ValueError("request has not been projected to the registered prefix tree")
        self._record(key)
        self.last_observation = ns

    def _record(self, key):
        self.since_fault[key] += 1
        self.observations += 1

    def _receipt(self, stripe, now_ns):
        if type(stripe) is not int or stripe != self.inflight or self.inflight is None:
            raise ValueError("receipt disagrees with the dispatched stripe")
        if (not _timestamp(now_ns) or now_ns <= self.boundary
                or (self.last_observation is not None and now_ns <= self.last_observation)):
            raise ValueError("receipt must follow all requests in its half-open interval")
        self.boundary = now_ns
        self.inflight = None

    def complete(self, stripe, now_ns):
        self._receipt(stripe, now_ns)
        self.completed.append(stripe)

    def fail(self, stripe, now_ns):
        self._receipt(stripe, now_ns)
        self.failed_file = stripe

    def supersede(self, stripe, now_ns):
        self._receipt(stripe, now_ns)
        self.superseded.append(stripe)
