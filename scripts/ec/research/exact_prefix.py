"""Exact serial scheduling of a registered batch of at most 16 stripes.

An AND requirement earns its weight only when its last missing member finishes.
All scores, capacities and comparisons use integers, including on journal replay.
"""
from collections import Counter, deque


def _cut(files, cost, terms):
    """Maximize time * earned(P) - weight * duration(P) by maximum closure."""
    time = sum(cost[i] for i in files)
    weight = sum(terms.values())
    # Vertices 0,1 are source and sink. Buying a term requires all its files.
    graph = [{} for _ in range(2 + len(files) + len(terms))]

    def edge(i, j, capacity):
        graph[i][j] = capacity
        graph[j][i] = 0

    for v, i in enumerate(files, 2):
        edge(v, 1, weight * cost[i])
    for u, (mask, w) in enumerate(terms.items(), 2 + len(files)):
        edge(0, u, w * time)
        for v, i in enumerate(files, 2):
            if mask & (1 << i):
                edge(u, v, time * weight + 1)

    # Blocking flows. A simple augmenting path visits at most 16 file nodes.
    def send(u, limit):
        if u == 1:
            return limit
        while arcs[u]:
            v = arcs[u][-1]
            if graph[u][v]:
                sent = send(v, min(limit, graph[u][v]))
                if sent:
                    graph[u][v] -= sent
                    graph[v][u] += sent
                    return sent
            arcs[u].pop()
        return 0

    while True:
        level = {0: 0}
        todo = deque([0])
        while todo:
            u = todo.popleft()
            for v, cap in graph[u].items():
                if cap and v not in level:
                    level[v] = level[u] + 1
                    todo.append(v)
        if 1 not in level:
            return sum(1 << i for v, i in enumerate(files, 2) if v in level)
        arcs = {u: [v for v, cap in graph[u].items() if cap and level[v] == d + 1]
                for u, d in level.items()}
        while send(0, time * weight):
            pass


def _subset(files, cost, terms):
    """Exact suffix DP. Subset sums avoid rescanning the terms at every state."""
    size = 1 << len(files)
    earned = [0] * size
    bits = [(1 << k, i) for k, i in enumerate(files)]
    for mask, w in terms.items():
        earned[sum(bit for bit, i in bits if mask & (1 << i))] += w
    for bit, _ in bits:
        for start in range(bit, size, 2 * bit):
            for j in range(start, start + bit):
                earned[j] += earned[j - bit]

    loss = [0] * size
    first = [None] * size
    for ready in range(size - 2, -1, -1):
        unpaid = earned[-1] - earned[ready]
        best = None
        for bit, i in bits:
            if not ready & bit:
                candidate = cost[i] * unpaid + loss[ready | bit]
                if best is None or candidate < best:
                    best = candidate
                    first[ready] = (bit, i)
        loss[ready] = best
    order = []
    ready = 0
    while first[ready]:
        bit, i = first[ready]
        order.append(i)
        ready |= bit
    return order, loss[0], size


def _forest(files, cost, terms):
    """Recognize positive root paths after contraction, then schedule the forest."""
    if not terms or len(terms) > len(files):
        return None

    # A proper submask sorts before its superset. Each term must extend
    # an existing path by exactly one previously unseen job. Mixed initial
    # read sets and zero marginal work can break this property.
    endpoints = {0: None}
    parent = dict.fromkeys(files)
    weight = dict.fromkeys(files, 0)
    seen = 0
    for mask in sorted(terms):
        bit = mask & ~seen
        prefix = mask ^ bit
        if not bit or bit & (bit - 1) or prefix not in endpoints:
            return None
        job = bit.bit_length() - 1
        parent[job] = endpoints[prefix]
        endpoints[mask] = job
        weight[job] = terms[mask]
        seen |= bit

    # A child before a missing ancestor can be moved just after its last
    # missing ancestor without delaying any benefit. That ancestor's positive
    # path weight then finishes strictly earlier. Thus every optimum respects
    # the forest, and each path earns its weight at its final job.
    order = []
    groups = {i: [i] for i in files}
    duration = {i: cost[i] for i in files}
    total = weight.copy()
    while groups:
        # Move a maximum-density group immediately after its parent (or
        # first for a root). A tie can cross only equal-density groups.
        # Keep the earliest FIFO head so old durable choices replay exactly.
        best = next(iter(groups))
        for i in groups:
            if total[i] * duration[best] > total[best] * duration[i]:
                best = i
        target = parent[best]
        group = groups.pop(best)
        if target is None:
            order.extend(group)
        else:
            groups[target].extend(group)
            duration[target] += duration[best]
            total[target] += total[best]
        for i in groups:
            if parent[i] == best:
                parent[i] = target

    elapsed = loss = 0
    for i in order:
        elapsed += cost[i]
        loss += weight[i] * elapsed
    return order, loss


def solve_exact(queue, weights, *, confirmed=0):
    """Use a certified density split where possible, then solve each part exactly."""
    if queue.n > 16:
        raise ValueError("exact scheduling supports at most 16 stripes")
    files, terms = queue.pending(weights, confirmed)
    cost = queue.cost
    forest = _forest(files, cost, terms)
    if forest is not None:
        order, opt = forest
        return dict(order=order, lower=opt, upper=opt, exact=True, method="prefix-forest", states=len(files))

    def solve(batch, needs):
        if not needs:
            return batch, 0, 1
        if len(batch) <= 5 or len(needs) > 512:
            return _subset(batch, cost, needs)
        front = _cut(batch, cost, needs)
        if not front:
            return _subset(batch, cost, needs)
        # With density r for the whole batch, the maximizing prefix P earns
        # >= r times the cost of any suffix removed from it. Adding any outside
        # subset earns <= r times its cost. Moving P ahead of interleaved
        # jobs therefore saves at least the weighted delay imposed on them.
        left, right = {}, Counter()
        for mask, w in needs.items():
            if mask & ~front:
                right[mask & ~front] += w
            else:
                left[mask] = w
        a, x, m = solve([i for i in batch if front & (1 << i)], left)
        b, y, n = solve([i for i in batch if not front & (1 << i)], right)
        delay = sum(cost[i] for i in a) * sum(right.values())
        return a + b, x + y + delay, m + n

    order, opt, states = solve(files, terms)
    return dict(order=order, lower=opt, upper=opt, exact=True, method="closure-subset", states=states)
