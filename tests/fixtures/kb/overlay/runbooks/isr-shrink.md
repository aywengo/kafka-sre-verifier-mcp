---
title: Investigating shrinking in-sync replica sets
kind: runbook
component: kafka
version: "4.3.2"
conditions:
  - Under-replicated partitions are reported on one or more brokers
  - A follower has fallen behind the leader of a partition
required_collectors:
  - ksre:collector/inspect-isr-status
symptoms:
  - ksre:symptom/urp-spike
---
# In-sync replica shrink

Use this runbook when the number of under-replicated partitions rises and stays above zero.

## Quick checks

List the partitions whose in-sync replica set is smaller than the replica set.

```sh
# partitions with a smaller in-sync replica set
kafka-topics.sh --bootstrap-server example-cluster-kafka-bootstrap:9092 --describe --under-replicated-partitions
```

Note which broker is missing from the in-sync set most often.

## Settings that change the outcome

### Minimum in-sync replicas

A producer that asks for acks=all gets an error when fewer replicas than `min.insync.replicas` are in sync.
Check the value on the topic and on the broker before changing anything. Review min.insync.replicas.

### Unclean leader election

When `unclean.leader.election.enable` is true, an out-of-sync replica may become leader and acknowledged
records can be lost. Leave it off unless the owners of the topic accept that trade.

#### Not a section

A fourth level heading does not start a new section.
