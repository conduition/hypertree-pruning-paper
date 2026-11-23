#!/usr/bin/env python3

# This python script computes CSV files to be rendered as tables in the Applications
# section of the paper.
#
# Logic for probability computation of FORS forgery is ported from the SPHINCS+ team's
# parameter exploration script available here:
#   https://sphincs.org/data/spx_parameter_exploration.sage
#
# This script should work out of the box on any machine with a python3 runtime, and
# uses no dependencies.

from decimal import Decimal, getcontext
from math import log2, log10, comb
import csv
import os
from os import path


getcontext().prec = int(log10(2**768)) + 1

KAPPA_BY_SET = {
  'slh_dsa_128s': 4, 'slh_dsa_128f': 6,
  'slh_dsa_192s': 3, 'slh_dsa_192f': 3,
  'slh_dsa_256s': 4, 'slh_dsa_256f': 4,
  'slh_dsa_128_24': 4, 'slh_dsa_192_24': 3, 'slh_dsa_256_24': 4,
  'shrincs': 4,
  'rls128gp1': 4, 'rls128gp2': 4, 'rls128gp3': 4,
}

# Pr[attacker H_msg call is covered by `sigs` FORS signatures among `leaves` keys]
#   = sum(
#       Pr[i signatures hit a leaf] * Pr[leaf is selected for exactly i signatures]
#       for i in range(1, sigs + 1)
#     )
#
# The above formula is defined in the SPHINCS+ paper, section 5. This
# formula below is a more efficient rewrite that computes the exact
# same quantity without summing such an enormous number of terms.
#
# TODO: link to paper once published
def compute_sigma(leaves, a, k, sigs):
  q = Decimal(1) / Decimal(2)**a
  one = Decimal(1)
  sigma = Decimal(0)
  for j in range(k + 1):
    t = (one - q)**j
    pgf = (one - (one - t) / Decimal(leaves))**sigs
    sigma += comb(k, j) * ((-1)**j) * pgf

  # Below the precision floor this sum leaves cancellation residue,
  # which can be negative.
  return max(sigma, Decimal(0))


#### Pruning analysis

# Snaps `v` to the nearest rational number such that `v * leaves` is an integer.
def surviving_fraction(leaves, v):
  return Decimal(round(leaves * v)) / Decimal(leaves)

# Pr[attacker H_msg call is covered by `sigs` FORS signatures among `leaves * v` keys]
# Expects v from surviving_fraction.
def pruning_sigma(leaves, v, a, k, sigs):
  return compute_sigma(round(leaves * v), a, k, sigs) * v

# Maximum-integer budget search, as per the "Scaling Signature Budget" section.
#
# Returns the largest integer budget q_s' whose pruned coverage probability does
# not exceed that of the unpruned key.
#
#   v * sum_i K_i A_i^{q_s'} <= compute_sigma(leaves, a, k, maxsigs)
#
# where A_i = 1 - DarkSide_i / (b - p) and b - p = round(leaves * v).
#
# The sum is monotonically increasing in q_s', so we use the highest
# power-of-two 2^j for which the sum stays under target. This brackets the budget
# within [2^j, 2^{j+1}). A greedy loop then fixes the remaining bits, highest order
# first, reusing the cached squarings {A_i^1, A_i^2, A_i^4, ...}.
#
# Expects v from surviving_fraction.
def max_budget(leaves, v, a, k, maxsigs, default_sigma):
  remaining_leaves = Decimal(round(leaves * v))
  if remaining_leaves < 1:
    return 0

  q = Decimal(1) / Decimal(2)**a
  one = Decimal(1)
  A = [one - (one - (one - q)**i) / remaining_leaves for i in range(k + 1)]
  K = [Decimal(comb(k, i)) * (-1 if i % 2 else 1) for i in range(k + 1)]

  target = default_sigma / v
  assert target < 1 # prevents infinite loop

  def total(pows):
    return sum((K[i] * pows[i] for i in range(k + 1)), Decimal(0))

  A_cache = [list(A)]  # A_cache[e] holds A_i^{2^e}
  if total(A_cache[0]) > target:
    return 0

  # Bracketing: find j such that 2^j <= q_s' < 2^(j+1)
  while True:
    nxt = [p * p for p in A_cache[-1]]
    if total(nxt) > target:
      break
    A_cache.append(nxt)
  j = len(A_cache) - 1

  # Bit decomposition of q_s'
  X = A_cache[j]
  budget = 1 << j
  for e in range(j - 1, -1, -1):
    X_next = [X[i] * A_cache[e][i] for i in range(k + 1)]
    if total(X_next) <= target:
      X = X_next
      budget |= 1 << e
  return budget


# h', d, w, len, a, k, q_s, lambda
PARAMETER_SET_GROUPS = {
  'slh_dsa': {
    'slh_dsa_128s':   [9,  7,  16, 35,  12, 14, 2**64, 128],
    'slh_dsa_128f':   [3,  22, 16, 35,  6,  33, 2**64, 128],
    'slh_dsa_192s':   [9,  7,  16, 51,  14, 17, 2**64, 192],
    'slh_dsa_192f':   [3,  22, 16, 51,  8,  33, 2**64, 192],
    'slh_dsa_256s':   [8,  8,  16, 67,  14, 22, 2**64, 256],
    'slh_dsa_256f':   [4,  17, 16, 67,  9,  35, 2**64, 256],
  },

  'sp800_230': {
    'slh_dsa_128_24': [22, 1,  4,  68,  24, 6,  2**24, 128],
    'slh_dsa_192_24': [21, 1,  8,  67,  25, 9,  2**24, 192],
    'slh_dsa_256_24': [21, 1,  4,  133, 25, 12, 2**24, 256],
  },

  'shrincs': {
    'shrincs': [9,  5,  16, 35,  13, 10, 2**40, 128],
  },

  'rls': {
    'rls128gp1': [15, 3, 256, 18, 23, 5, 2**30, 128],
    'rls128gp2': [15, 3, 256, 18, 19, 6, 2**30, 128],
    'rls128gp3': [14, 3, 256, 18, 24, 5, 2**30, 128],
  },
}

SAMPLES = 512

def generate_table_rows(psets, relative=False, diagnostics=True):
  """Build the CSV rows for a set of parameter sets, sampling the balanced
  pruning rate over `range(SAMPLES + 1)`.

  Each data cell is the log2 signature budget, or -- when `relative=True` --
  the budget *ratio* `maxsigs'/maxsigs`, which lets every parameter set be
  compared on one shared grid. `diagnostics` enables the per-rate trace lines
  and the `x_peak` summary printed during a verbose run.
  """
  rows = [['%.6f' % ((i - 1) / SAMPLES)] + [''] * len(psets) for i in range(SAMPLES + 1)]
  rows[0][0] = 'pruning_rate'

  for j, (pset_name, params) in enumerate(psets.items()):
    rows[0][j + 1] = pset_name
    h, d, w, l, a, k, maxsigs, _ = params
    leaves = 2 ** (h * d)

    default = compute_sigma(leaves, a, k, maxsigs)

    print('PARAMSET %s%s' % (pset_name, ' (relative)' if relative else ''))
    print('----------------------------------')
    for i in range(SAMPLES):
      r = Decimal(rows[i + 1][0])          # balanced pruning rate
      v = surviving_fraction(leaves, Decimal(1 - r) ** d)

      # too few usable leaves
      if v * leaves < 2:
        break

      maxsigs_modified = max_budget(leaves, v, a, k, maxsigs, default)
      sigma = pruning_sigma(leaves, v, a, k, maxsigs_modified)

      assert sigma <= default
      if diagnostics:
        print(
          'rate = %.3f: v = 2**%.2f leaves = 2**%.2f budget = 2**%.6f sigma = 2**%.4f' %
          (r, log2(v), log2(leaves * v), log2(maxsigs_modified), log2(sigma))
        )
      rows[i + 1][j + 1] = ('%.6f' % (maxsigs_modified / maxsigs)
                            if relative else '%.6f' % log2(maxsigs_modified))

    if diagnostics:
      kappa = KAPPA_BY_SET[pset_name]
      x_peak = 1 - (Decimal(kappa) / Decimal(w * l * 2 ** h)) ** (Decimal(1) / Decimal(d + 1))
      v = surviving_fraction(leaves, (1 - x_peak) ** d)
      maxsigs_modified = max_budget(leaves, v, a, k, maxsigs, default)
      sign_cost = w * l * d * 2 ** h * (1 - x_peak) + kappa * (1 - x_peak) ** (-d)
      print('kappa = %d x_peak = %.6f budget = 2**%.6f sign_cost = %.2f' %
            (kappa, x_peak, log2(maxsigs_modified), sign_cost))
      print()

  return rows


def all_parameter_sets():
  """Flatten every parameter-set group into one `{name: params}` dict."""
  all_psets = {}
  for psets in PARAMETER_SET_GROUPS.values():
    all_psets.update(psets)
  return all_psets


if __name__ == "__main__":
  os.makedirs('tables', exist_ok=True)

  for group, psets in PARAMETER_SET_GROUPS.items():
    group_table = path.join("tables", group + '.csv')
    with open(group_table, 'w') as fh:
      writer = csv.writer(fh)
      writer.writerows(generate_table_rows(psets))

  with open(path.join("tables", "relative.csv"), 'w') as fh:
    writer = csv.writer(fh)
    writer.writerows(generate_table_rows(all_parameter_sets(), relative=True, diagnostics=False))
