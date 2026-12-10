// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

package io.rustegon.driver;

/**
 * A counter read by {@link DocumentCounters#get(java.util.List)} (data-model.md §10, PD-323).
 *
 * @param name the counter name
 * @param value the value; {@code null} for a counter never incremented (or deleted)
 */
public record CounterValue(String name, Long value) {}
