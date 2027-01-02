# Time a decision

From the repository root run

```sh
make benchmark
```

The [benchmark](https://github.com/dimaggi-ai/tool-guard-core/blob/v0.9.0/crates/tg-cli/src/benchmark.rs) prepares one policy once.
It repeats an `issue_refund` call for 200 against a cap of 500 in enforcement
mode. Each sample times one in-process decision, including JSON input.
It truncates elapsed time to whole microseconds before sorting.

| CPU | Trials | Median | 95th percentile | 99th percentile | Maximum |
| --- | ---: | ---: | ---: | ---: | ---: |
| AMD Ryzen 7 7700, shared host | 10,000 | 1 µs | 1 µs | 3 µs | 55 µs |

The run excludes process startup, policy preparation, HTTP and log writes.
Measure those with the policies and storage you intend to use.
For concurrent hooks, include [log lock waits](operating.md#when-the-log-cannot-be-written).
For an embedded engine, budget [stack and arena space](engine.md#library-lifecycle)
for each thread.

## A complete hook call

An agent starts the hook program once for every tool call. We measured from
the start of the process to its exit, including the write to the audit log.
Ranges give the lowest and highest medians of three runs on
28 December 2026.

| Audit log | 0.8.1 | 0.9.0 |
| --- | ---: | ---: |
| Off | 2.1 to 2.4 ms | 0.2 ms |
| On, new file | 4.2 to 4.6 ms | 1.7 ms |
| On, 10,000 records | 166 to 173 ms | 1.7 ms |

0.8.1 reads its policy file and the whole log on every call. 0.9.0 reads the
prepared rules and the last log record. Most of its time with the log on goes
into waiting for the disk.

We ran the release builds of both versions in alternating blocks on an AMD
Ryzen 7 7700 with Linux and an ext4 file system on an NVMe drive. The
processor's clock was limited to 3.8 GHz. Both used the coding agent policy
from 0.8.1 and the command `git status`. Times grow when the computer is
busy.
