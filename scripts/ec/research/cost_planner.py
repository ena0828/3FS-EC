"""Repair planner with a historical estimate of usable-prefix attention work."""
from collections import Counter
import math

if __package__:
    from .planner import Planner
else:
    from planner import Planner


def prefix_value(depth, length):
    """Return reusable forward tokens and causal QK pairs for the stories260K metric."""
    if type(length) is not int or length < 0 or type(depth) is not int or not 0 <= depth <= 2:
        raise ValueError("invalid input length or prefix depth")
    tokens = min(128 * depth, max(0, min(length, 512) - 1))
    return tokens, 20 * tokens * (tokens + 1)


class CostPlanner(Planner):
    """Use the same demand posterior as Planner and freeze length costs at the fault."""

    def __init__(self, reference, historical_lengths, *, start_ns):
        counts = Counter()
        for (files, length), count in historical_lengths.items():
            if type(length) is not int or length < 128 * len(files) or type(count) is not int or count < 0:
                raise ValueError("inconsistent historical length or multiplicity")
            counts[files] += count
        super().__init__(reference, counts, start_ns=start_ns)
        normalizer = prefix_value(1, 512)[1]
        cumulative = {p: [prefix_value(d, 512)[1] for d in range(len(p) + 1)] for p in self.paths}
        samples = Counter()
        for (files, length), count in historical_lengths.items():
            path = self._path(files)
            samples[path] += count
            for depth in range(1, len(path) + 1):
                cumulative[path][depth] += count * prefix_value(depth, length)[1]
        self.marginal_weights = {
            p: tuple((values[d + 1] - values[d]) / ((samples[p] + 1) * normalizer) for d in range(len(p)))
            for p, values in cumulative.items()
        }

    def _expected_depths(self, mixture, healthy):
        first = math.fsum(prob * self.marginal_weights[path][0]
                          for path, prob in mixture.items() if path and path[0] in healthy)
        second = math.fsum(prob * self.marginal_weights[path][1] for path, prob in mixture.items()
                           if len(path) == 2 and path[0] in healthy and path[1] in healthy)
        return first, second
