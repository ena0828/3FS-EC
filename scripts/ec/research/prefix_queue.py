"""Plan a finite same-priority repair batch with integer prefix-completion costs."""
from collections import Counter
from functools import cmp_to_key, lru_cache
from math import lcm


def requirements(demand, scenarios, size, *, marginal=None):
    """Aggregate every prefix's demand at its set of still-unreadable files."""
    if type(size) is not int or not 1 <= size <= 32:
        raise ValueError("expected 1 to 32 candidate indices")
    if marginal is None:
        marginal = (1,) * size
    elif len(marginal) != size or any(type(w) is not int or w < 0 for w in marginal):
        raise ValueError("expected nonnegative marginal values by index")
    masks = tuple(scenarios)
    if not masks or any(type(m) is not int or not 0 <= m < 1 << size for m in masks):
        raise ValueError("invalid joint read scenario")
    result = Counter()
    for path, weight in demand.items():
        if type(weight) is not int or weight < 0:
            raise ValueError("demand weights must be nonnegative integers")
        prefix = 0
        for f in path:
            if type(f) is not int or not 0 <= f < size:
                raise ValueError("unknown file in prefix")
            prefix |= 1 << f
            value = weight * marginal[f]
            if value:
                for mask in masks:
                    result[prefix & ~mask] += value
    return dict(result)


class RepairQueue:
    """All indices are local to this immutable batch; FIFO resolves exact ties."""

    def __init__(self, durations, fifo):
        self.cost = tuple(durations)
        self.fifo = tuple(fifo)
        self.n = len(self.cost)
        if not 1 <= self.n <= 32 or any(type(c) is not int or c <= 0 for c in self.cost):
            raise ValueError("expected 1 to 32 positive integer service times")
        if (any(type(f) is not int for f in self.fifo) or
                sorted(self.fifo) != list(range(self.n))):
            raise ValueError("FIFO must identify every candidate exactly once")
        self.all_files = (1 << self.n) - 1

    def pending(self, weights, confirmed):
        """Contract already usable stripes and merge equivalent pending requirements."""
        if type(confirmed) is not int or not 0 <= confirmed <= self.all_files:
            raise ValueError("invalid confirmed set")
        remaining = [f for f in self.fifo if not confirmed & (1<<f)]
        if not remaining:
            raise ValueError("no pending files")
        terms = Counter()
        for mask, weight in weights.items():
            if (type(weight) is not int or weight < 0 or type(mask) is not int or
                    not 0 <= mask <= self.all_files):
                raise ValueError("invalid weighted requirement")
            needed = mask & ~confirmed
            if needed and weight:
                terms[needed] += weight

        return remaining, terms

    def solve(self, weights, *, confirmed=0, force_local=False):
        """Return an achievable loss, a certified lower bound and one ordered suffix."""
        remaining, terms = self.pending(weights, confirmed)

        @lru_cache(maxsize=4096)
        def unmet(ready):
            return sum(w for m,w in terms.items() if m & ~ready)

        def direct(order):
            loss = ready = 0
            for f in order:
                loss += self.cost[f]*unmet(ready)
                ready |= 1<<f
            return loss

        if len(remaining) <= 8 and not force_local:
            choices = {}

            @lru_cache(maxsize=256)
            def best(ready):
                if ready | confirmed == self.all_files:
                    return 0
                pending = unmet(ready)
                loss = None
                for f in remaining:
                    if not ready & (1<<f):
                        candidate = pending*self.cost[f]+best(ready | (1<<f))
                        if loss is None or candidate < loss:
                            loss, choices[ready] = candidate, f
                return loss

            upper = best(0)
            order = []
            ready = 0
            while ready in choices:
                f = choices[ready]
                order.append(f)
                ready |= 1<<f
            return dict(order=order, lower=upper, upper=upper, exact=True,
                        method="subset", states=best.cache_info().currsize)

        order = []
        ready = 0
        for _ in remaining:
            chosen = None
            gain = 0
            current = unmet(ready)
            for f in remaining:
                if not ready & (1<<f):
                    extra = current-unmet(ready | (1<<f))
                    if chosen is None or extra*self.cost[chosen] > gain*self.cost[f]:
                        chosen, gain = f,extra
            order.append(chosen)
            ready |= 1<<chosen

        rank = {f:i for i,f in enumerate(self.fifo)}
        candidates = []
        for initial in (remaining,order):
            trial = list(initial)
            for _ in range(2):
                ready = 0
                for i in range(len(trial)-1):
                    a,b = trial[i:i+2]
                    base = unmet(ready)
                    gain_a = base-unmet(ready | (1<<a))
                    gain_b = base-unmet(ready | (1<<b))
                    if gain_b*self.cost[a] > gain_a*self.cost[b]:
                        trial[i],trial[i+1] = b,a
                    ready |= 1<<trial[i]
            candidates.append((direct(trial),tuple(rank[f] for f in trial),trial))
        upper,_,order = min(candidates)
        # Each requirement completes no earlier than its members' total service.
        own = sum(w*sum(self.cost[f] for f in remaining if m & (1<<f)) for m,w in terms.items())
        # Its last completion is also at least the mean of member completions.
        scale = lcm(*(m.bit_count() for m in terms)) if terms else 1
        shares = {f:sum(w*(scale//m.bit_count()) for m,w in terms.items() if m & (1<<f))
                  for f in remaining}

        def compare(a,b):
            return shares[b]*self.cost[a]-shares[a]*self.cost[b]

        elapsed = relaxed = 0
        for f in sorted(remaining,key=cmp_to_key(compare)):
            elapsed += self.cost[f]
            relaxed += elapsed*shares[f]
        lower = max(own,(relaxed+scale-1)//scale)
        return dict(order=order, lower=lower, upper=upper, exact=lower==upper,
                    method="local", states=unmet.cache_info().currsize)
