"""Receding-horizon repair ordering under a learned categorical KV prefix demand model."""
from collections import Counter
from itertools import permutations, product
import math


class Planner:
    """Observe request paths while a repair is in flight; advance only on its completion."""

    def __init__(self, reference, prior_counts, *, start_ns):
        self.reference = tuple(reference)
        if len(self.reference) != 4 or len(set(self.reference)) != 4:
            raise ValueError("expected four distinct candidate files")
        if any(type(f) is not int or f < 0 for f in self.reference):
            raise ValueError("expected nonnegative file numbers")
        if type(start_ns) is not int or start_ns < 0:
            raise ValueError("invalid start time")
        self.boundary = start_ns
        self.last_observation = None
        self.inflight = None
        self.completed = []
        self.paths = ((),) + tuple((f,) for f in self.reference) + tuple(product(self.reference, repeat=2))
        history = Counter()
        for path, n in prior_counts.items():
            if type(n) is not int or n < 0:
                raise ValueError("invalid historical count")
            history[self._path(path)] += n
        self.history_size = sum(history.values())
        denominator = self.history_size + len(self.paths) / 2
        self.baseline = {path:(history[path]+0.5)/denominator for path in self.paths}
        self.since_fault = Counter()
        self.observations = 0
        self.log_odds = 0.0

    def _path(self, files):
        if len(files)>2 or any(type(f) is not int for f in files):
            raise ValueError("expected at most two prefix pages")
        path = []
        for file in files:
            if file not in self.reference:
                break
            path.append(file)
        return tuple(path)

    def _adaptive(self, path):
        return (16*self.baseline[path]+self.since_fault[path])/(16+self.observations)

    def observe(self, ns, path):
        if self.inflight is None or type(ns) is not int or ns < self.boundary:
            raise ValueError("request outside the current repair interval")
        if self.last_observation is not None and ns < self.last_observation:
            raise ValueError("out-of-order request")
        key = self._path(path)
        self.log_odds += math.log(self._adaptive(key)) - math.log(self.baseline[key])
        self.since_fault[key] += 1
        self.observations += 1
        self.last_observation = ns

    def _check_completion(self, file_id, now_ns):
        if self.inflight is None or type(file_id) is not int or file_id != self.inflight or type(now_ns) is not int:
            raise ValueError("completion does not match the in-flight file")
        if now_ns <= self.boundary or (self.last_observation is not None and now_ns <= self.last_observation):
            raise ValueError("completion must follow all observations in its half-open interval")

    def complete(self, file_id, now_ns):
        self._check_completion(file_id, now_ns)
        self.completed.append(file_id)
        self.boundary = now_ns
        self.inflight = None

    def _expected_depths(self, mixture, healthy):
        first = math.fsum(prob for path, prob in mixture.items() if path and path[0] in healthy)
        second = math.fsum(prob for path, prob in mixture.items()
                           if len(path)==2 and path[0] in healthy and path[1] in healthy)
        return first, second

    def _score_order(self, mixture, order):
        healthy = set(self.completed)
        value = 0.0
        for file in order[:-1]:
            healthy.add(file)
            first, second = self._expected_depths(mixture, healthy)
            value += first
            value += second
        return value

    def decide(self, now_ns):
        if self.inflight is not None or type(now_ns) is not int or now_ns != self.boundary or len(self.completed)==4:
            raise ValueError("a decision requires a start or positive completion")
        # Stable logistic transform of the cumulative predictive log likelihood ratio.
        x = math.exp(-abs(self.log_odds))
        weight = 1/(1+x) if self.log_odds >= 0 else x/(1+x)
        mixture = {p:(1-weight)*self.baseline[p]+weight*self._adaptive(p) for p in self.paths}
        remaining = [f for f in self.reference if f not in self.completed]
        scores = {order:self._score_order(mixture, order) for order in permutations(remaining)}
        best = max(scores.values())
        # permutations() yields the historical ranking first among ties.
        order = next(p for p,s in scores.items() if best-s <= 1e-12)
        self.inflight = order[0]
        return dict(selected=order[0], order=list(order), now_ns=now_ns, completed=self.completed.copy(),
                    last_observation_ns=self.last_observation, observations=self.observations,
                    historical_requests=self.history_size, adaptive_probability=weight, log_odds=self.log_odds,
                    score=scores[order], candidates=[dict(order=list(p), score=s) for p,s in scores.items()],
                    predictions=[dict(path=list(p), historical_probability=self.baseline[p],
                                      observations=self.since_fault[p], probability=mixture[p]) for p in self.paths])
