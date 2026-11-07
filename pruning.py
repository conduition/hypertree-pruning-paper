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
from math import log2, log10, ceil, comb, e, factorial, log
from collections.abc import Hashable
from argparse import ArgumentParser
import csv
import os
from os import path


#### Generic caching layer to save time
class memoized(object):
  def __init__(self,func):
    self.func = func
    self.cache = {}
    self.__name__ = 'memoized:' + func.__name__
  def __call__(self,*args):
    if not isinstance(args, Hashable):
      return self.func(*args)
    if not args in self.cache:
      self.cache[args] = self.func(*args)
    return self.cache[args]


#### SPHINCS+ analysis

# Pr[exactly r sigs hit the leaf targeted by this forgery attempt]
@memoized
def qhitprob(leaves, qs, r):
  p = 1 / Decimal(leaves)
  return comb(qs, r) * p**r * (1 - p)**(qs - r)

# Pr[FORS forgery given that exactly r sigs hit the leaf] = (1-(1-1/(2^a))^r)^k
@memoized
def forgeryprob(a, r, k):
  if k == 1: return 1 - (1 - 1 / Decimal(2**a))**r
  return forgeryprob(a, r, 1) * forgeryprob(a, r, k-1)

@memoized
def sigmalimit(tsec):
  return 1 / Decimal(2**tsec)

@memoized
def donelimit(tsec):
  return 1 - sigmalimit(tsec) / Decimal(2**20)


getcontext().prec = int(log10(2**356)) + 1


# Pr[attacker H_msg call is covered by `sigs` FORS signatures among `leaves` keys]
def compute_sigma(leaves, a, k, sigs, tsec):
  sigma = 0
  done = qhitprob(leaves, sigs, 0)
  for r in range(1, sigs):
    t = qhitprob(leaves, sigs, r)
    sigma += t * forgeryprob(a, r, k)
    done += t
    r += 1
    if done >= donelimit(tsec): break

  sigma += min(0, 1 - done)
  return sigma


#### Pruning analysis

# Pr[attacker H_msg call is covered by `sigs` FORS signatures among `leaves * v` keys]
def pruning_sigma(leaves, v, a, k, sigs, tsec):
  return compute_sigma(round(leaves * v), a, k, sigs, tsec) * v

# Bisection search for the root of a function f in the domain `[minimum, maximum]`.
# Return value is undefined if the root is not in this domain.
def bisect_root(minimum, maximum, max_steps, f, threshold):
  for i in range(max_steps):
    x = (minimum + maximum) / Decimal(2)
    y = f(x)
    if abs(y) < threshold:
      return x
    elif y < 0:
      minimum = x
    elif y > 0:
      maximum = x

  # bisection failed, return the best known lower bound.
  return minimum

# bracketing, to find a min/max domain for bisection.
def bracket_root(min_x, step_rate, f):
  max_x = min_x * step_rate
  y = f(min_x)
  z = f(max_x)
  while True:
    if y * z <= 0 or y == z: # wait for sign change
      return min_x, max_x
    min_x = max_x
    max_x *= step_rate
    y = z
    z = f(max_x)

# Find the restorative cofactor `u` such that pruned security on `leaves * v` leaves after
# `u * v * maxsigs` is equivalent to security on `leaves` after `maxsigs` signatures.
# Uses a bracket-then-bisect search technique.
def find_u(leaves, r, v, a, k, min_u, maxsigs, tsec):
  default = compute_sigma(leaves, a, k, maxsigs, tsec)
  f = lambda u: pruning_sigma(leaves, v, a, k, round(u * v * maxsigs), tsec) - default
  min_u, max_u = bracket_root(min_u, Decimal(1.05), f)
  return bisect_root(min_u, max_u, 32, f, threshold=1 / Decimal(2**(tsec + 20)))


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

def generate_table_rows(psets):
  rows = [['%.6f' % ((i - 1) / SAMPLES)] + [''] * (len(psets)) for i in range(SAMPLES + 1)]
  rows[0][0] = 'pruning_rate'

  for j, (pset_name, params) in enumerate(psets.items()):
    rows[0][j+1] = pset_name
    h, d, w, l, a, k, maxsigs, tsec = params
    leaves = 2**(h*d)

    default = compute_sigma(leaves, a, k, maxsigs, tsec)
    u = Decimal(1.0)

    print('PARAMSET %s' % (pset_name))
    print('----------------------------------')
    for i in range(0, SAMPLES):
      r = Decimal(rows[i + 1][0]) # balanced pruning rate
      v = Decimal(1 - r)**d


      # too few usable leaves
      if v * leaves < 2:
        break

      u = find_u(leaves, r, v, a, k, u, maxsigs, tsec)

      maxsigs_modified = round(u * v * maxsigs)
      sigma = pruning_sigma(leaves, v, a, k, maxsigs_modified, tsec)

      print(
        'rate = %.3f: v = 2**%.2f leaves = 2**%.2f budget = 2**%.6f sigma = 2**%.4f u = %.3f' %
        (r, log2(v), log2(leaves * v), log2(u * v * maxsigs), log2(sigma), u)
      )
      assert sigma <= default or abs(sigma - default) < (1 / Decimal(2**(tsec + 20)))
      rows[i + 1][j + 1] = '%.6f' % log2(maxsigs_modified)

    x_infl = 1 - Decimal(1/(w*l*2**h))**Decimal(1/(d+1))
    v = Decimal(1 - x_infl)**d
    u = find_u(leaves, x_infl, v, a, k, Decimal(1.0), maxsigs, tsec)
    maxsigs_modified = round(u * v * maxsigs)
    sign_cost = w * l * d * 2**h * (1 - x_infl) + (1 - x_infl)**(-d)
    print('x_infl = %.6f budget = 2**%.6f sign_cost = %.2f' % (x_infl, log2(maxsigs_modified), sign_cost))
    print()

  return rows

# TODO: merge this back into above function
def generate_table_rows_relative():
  all_psets = {}
  for psets in PARAMETER_SET_GROUPS.values():
    for pset_name, pset in psets.items():
      all_psets[pset_name] = pset


  rows = [['%.6f' % ((i - 1) / SAMPLES)] + [''] * (len(all_psets)) for i in range(SAMPLES + 1)]
  rows[0][0] = 'pruning_rate'

  for j, (pset_name, params) in enumerate(all_psets.items()):
    rows[0][j+1] = pset_name
    h, d, w, l, a, k, maxsigs, tsec = params
    leaves = 2**(h*d)

    default = compute_sigma(leaves, a, k, maxsigs, tsec)
    u = Decimal(1.0)

    print('PARAMSET %s (relative)' % (pset_name))
    print('----------------------------------')
    for i in range(0, SAMPLES):
      r = Decimal(rows[i + 1][0]) # balanced pruning rate
      v = Decimal(1 - r)**d

      # too few usable leaves
      if v * leaves < 2:
        break

      u = find_u(leaves, r, v, a, k, u, maxsigs, tsec)

      maxsigs_modified = round(u * v * maxsigs)
      sigma = pruning_sigma(leaves, v, a, k, maxsigs_modified, tsec)

      assert sigma <= default or abs(sigma - default) < (1 / Decimal(2**(tsec + 20)))
      rows[i + 1][j + 1] = '%.6f' % (maxsigs_modified / maxsigs)

  return rows


if __name__ == "__main__":
  os.makedirs('tables', exist_ok=True)

  for group, psets in PARAMETER_SET_GROUPS.items():
    group_table = path.join("tables", group + '.csv')
    with open(group_table, 'w') as fh:
      writer = csv.writer(fh)
      writer.writerows(generate_table_rows(psets))

  with open(path.join("tables", "relative.csv"), 'w') as fh:
    writer = csv.writer(fh)
    writer.writerows(generate_table_rows_relative())
