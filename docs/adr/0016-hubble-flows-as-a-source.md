# 0016. Hubble flows as a source

Status: Accepted (2026-12-29)

## Context

In a Kubernetes cluster that runs Cilium, Hubble already records which pod talked to what, which
names it looked up and what network policy refused. A network sensor beside the cluster sees
less: traffic after address translation, no pod names, and nothing of a connection that policy
stopped on the node.

Those flows are the best place to notice a workload that sends data out, whether a program was
compromised or an automated agent was talked into it. Two signs stand out: calls that policy
refuses, and data packed into DNS names.

## Decision

- **A `hubble` adapter** reads one line of Hubble's JSON export per record, with or without a
  field mask. It gives `dns.query`, `dns.answer` or `network.flow` observations.
- **A policy refusal is a detection**, `hubble.policy_denied`, with authorship `local`: the
  enforcer applied a rule the estate wrote ([0002](0002-epistemic-layers.md)). Drops for other
  reasons stay observations.
- **Names are measured, not judged.** The adapter gives the main domain, and the length and
  number of labels in front of it. The rules in the `hubble` pack decide what is too much.
- **The main domain is the last two labels.** A public suffix list changes over time, and an
  adapter must give the same output for the same input. Under a suffix such as `co.uk` the
  approximation groups too much, so it can give a false finding but not miss one.
- **Only the main domain becomes an entity key.** A sender can invent endless names.
- **A deployment may mask names before it ships them**, for instance by replacing every
  character in front of the main domain. The measures, and so the rules, come out the same.

## Consequences

- The rules work on connections and lookups. They do not see how many bytes went to a place that
  is allowed, nor anything inside an encrypted connection.
- Hubble can lose flows under load, and an export filter decides what is there at all. No finding
  does not prove that nothing left.
- Which workloads are watched is chosen in Hubble's export filter, not in the pack. A busy
  cluster exported whole would be far too many records for this store
  ([0004](0004-storage.md)).
