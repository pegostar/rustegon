// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { parseConnectionString, resolveSettings } from '../../src/index.ts';
import { aliasConcern, levelOf } from '../../src/context.ts';
import { newerToken } from '../../src/session.ts';
import { ReadConsistencyLevel } from '../../src/generated/rustegon/v1/common_pb.js';

const level = (value: string) => resolveSettings(parseConnectionString(`rustegon://h/?readConsistency=${value}`)).readConsistency;

void test('TC-CON-004 levels and Cassandra aliases map as consistency.md §4 (PD-769)', () => {
  const cases: [string, ReadConsistencyLevel, 'all' | undefined][] = [
    ['session', ReadConsistencyLevel.SESSION, undefined],
    ['SNAPSHOT', ReadConsistencyLevel.SNAPSHOT, undefined],
    ['ONE', ReadConsistencyLevel.FOLLOWER, undefined],
    ['local_one', ReadConsistencyLevel.FOLLOWER, undefined],
    ['QUORUM', ReadConsistencyLevel.LINEARIZABLE, undefined],
    ['local_quorum', ReadConsistencyLevel.LINEARIZABLE, undefined],
    ['EACH_QUORUM', ReadConsistencyLevel.LINEARIZABLE, 'all'],
    ['all', ReadConsistencyLevel.LINEARIZABLE, 'all'],
    ['serial', ReadConsistencyLevel.LINEARIZABLE, undefined],
    ['LOCAL_SERIAL', ReadConsistencyLevel.LINEARIZABLE, undefined],
  ];
  for (const [text, proto, concern] of cases) {
    const parsed = level(text);
    assert.ok(parsed !== undefined && parsed !== null, text);
    assert.equal(levelOf(parsed), proto, text);
    assert.equal(aliasConcern(parsed), concern, text);
  }
});

void test('TC-CON-003 the session keeps the largest causality token (PD-768)', () => {
  assert.equal(newerToken('1.5.0', null), true);
  assert.equal(newerToken('1.5.1', '1.5.0'), true);
  assert.equal(newerToken('1.10.0', '1.9.7'), true);
  assert.equal(newerToken('1.5.0', '1.5.1'), false);
  assert.equal(newerToken('1.5.0', '1.5.0'), false);
  assert.equal(newerToken('garbage', '1.5.0'), false);
  assert.equal(newerToken('1.5.0', 'garbage'), true);
});
