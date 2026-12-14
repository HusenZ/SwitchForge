# SwitchForge benchmark report

Environment: macos / aarch64, 10 logical CPUs, `release` build, single-threaded simulator, 1000000 packets per scenario, median of 5 runs.

Wall-clock figures are measurements from this run on this machine; simulated figures are deterministic.

## Summary

| scenario | ports | rules | packets | events | wall (median) | events/s | packets/s | parse+classify ns/pkt | deterministic | conservation |
|---|---:|---:|---:|---:|---:|---:|---:|---:|:-:|:-:|
| uniform-4p | 4 | 6 | 1000000 | 3000000 | 132.3 ms | 22.67 M| 7.56 M| 34.1 | yes | ok |
| uniform-16p-acl64 | 16 | 82 | 1000000 | 3000000 | 230.5 ms | 13.02 M| 4.34 M| 115.9 | yes | ok |
| incast-16p | 16 | 18 | 1000000 | 2200826 | 90.6 ms | 24.30 M| 11.04 M| 26.9 | yes | ok |
| burst-8p | 8 | 10 | 1000000 | 2974925 | 140.7 ms | 21.15 M| 7.11 M| 35.9 | yes | ok |
| mixed-8p-flood | 8 | 26 | 1000000 | 3110106 | 163.0 ms | 19.08 M| 6.13 M| 54.4 | yes | ok |

## Simulated results

| scenario | simulated time | delivered | throughput | dropped (ingress / queue) | latency p50 | p99 | max | max queue | mean util |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| uniform-4p | 102.491 ms | 1000000 | 27.98 Gb/s | 0 / 0 | 1.227 us | 3.930 us | 7.871 us | 24 | 70.0% |
| uniform-16p-acl64 | 20.097 ms | 1000000 | 142.35 Gb/s | 0 / 0 | 2.722 us | 14.672 us | 32.251 us | 119 | 89.0% |
| incast-16p | 64.237 ms | 200826 | 9.98 Gb/s | 0 / 799174 | 21.048 us | 28.327 us | 35.088 us | 64 | 6.2% |
| burst-8p | 24.028 ms | 974925 | 117.11 Gb/s | 0 / 25075 | 1.781 us | 9.053 us | 13.573 us | 64 | 58.6% |
| mixed-8p-flood | 71.913 ms | 1110106 | 44.29 Gb/s | 10050 / 0 | 972.000 ns | 3.414 us | 8.239 us | 22 | 55.4% |

## uniform-4p

4 x 10G ports, uniform all-to-all at 70% load, IMIX, 4 forwarding rules

Run wall times (ms): 135.1, 132.2, 132.3, 132.0, 133.1. Trace digest `d9aaf550cc11e622`.

| port | rx pkts | tx pkts | queue drops | max queue | mean queue | utilization | p99 latency |
|---:|---:|---:|---:|---:|---:|---:|---:|
| 0 | 250000 | 249993 | 0 | 24 | 1.55 | 69.9% | 3.916 us |
| 1 | 250000 | 250003 | 0 | 23 | 1.57 | 69.9% | 3.962 us |
| 2 | 250000 | 249792 | 0 | 23 | 1.54 | 69.8% | 3.884 us |
| 3 | 250000 | 250212 | 0 | 22 | 1.57 | 70.2% | 3.963 us |

## uniform-16p-acl64

16 x 10G ports, uniform all-to-all at 90% load, IMIX, 64 ACL rules ahead of 16 forwarding rules

Run wall times (ms): 233.8, 230.5, 231.1, 227.1, 227.4. Trace digest `2d27e36f8555fcbb`.

| port | rx pkts | tx pkts | queue drops | max queue | mean queue | utilization | p99 latency |
|---:|---:|---:|---:|---:|---:|---:|---:|
| 0 | 62500 | 62908 | 0 | 86 | 9.46 | 89.7% | 18.794 us |
| 1 | 62500 | 62535 | 0 | 51 | 7.23 | 88.6% | 10.784 us |
| 2 | 62500 | 62230 | 0 | 68 | 8.73 | 88.3% | 13.980 us |
| 3 | 62500 | 62689 | 0 | 56 | 8.33 | 89.0% | 12.510 us |
| 4 | 62500 | 62627 | 0 | 78 | 10.62 | 89.6% | 16.020 us |
| 5 | 62500 | 62369 | 0 | 67 | 7.68 | 88.0% | 11.499 us |
| 6 | 62500 | 62727 | 0 | 54 | 9.14 | 89.3% | 12.780 us |
| 7 | 62500 | 62528 | 0 | 57 | 7.75 | 88.7% | 11.747 us |
| 8 | 62500 | 62681 | 0 | 63 | 9.07 | 89.0% | 15.097 us |
| 9 | 62500 | 62420 | 0 | 74 | 9.44 | 89.2% | 16.099 us |
| 10 | 62500 | 62010 | 0 | 66 | 8.38 | 88.2% | 13.033 us |
| 11 | 62500 | 62487 | 0 | 87 | 9.04 | 88.8% | 14.046 us |
| 12 | 62500 | 62357 | 0 | 66 | 9.49 | 89.1% | 14.212 us |
| 13 | 62500 | 62483 | 0 | 98 | 10.94 | 89.6% | 23.138 us |
| 14 | 62500 | 62451 | 0 | 65 | 9.07 | 89.4% | 13.181 us |
| 15 | 62500 | 62498 | 0 | 119 | 9.44 | 89.1% | 16.932 us |

## incast-16p

16 x 10G ports, 15 senders at 30% load each into port 0 (4.5x oversubscribed), IMIX

Run wall times (ms): 90.6, 90.8, 90.7, 89.7, 90.0. Trace digest `2370f8a9f6543d78`.

Drops by reason: `queue_full` 799174.

| port | rx pkts | tx pkts | queue drops | max queue | mean queue | utilization | p99 latency |
|---:|---:|---:|---:|---:|---:|---:|---:|
| 0 | 0 | 200826 | 799174 | 64 | 63.39 | 99.8% | 28.327 us |
| 1 | 66667 | 0 | 0 | 0 | 0.00 | 0.0% | - |
| 2 | 66667 | 0 | 0 | 0 | 0.00 | 0.0% | - |
| 3 | 66667 | 0 | 0 | 0 | 0.00 | 0.0% | - |
| 4 | 66667 | 0 | 0 | 0 | 0.00 | 0.0% | - |
| 5 | 66667 | 0 | 0 | 0 | 0.00 | 0.0% | - |
| 6 | 66667 | 0 | 0 | 0 | 0.00 | 0.0% | - |
| 7 | 66667 | 0 | 0 | 0 | 0.00 | 0.0% | - |
| 8 | 66667 | 0 | 0 | 0 | 0.00 | 0.0% | - |
| 9 | 66667 | 0 | 0 | 0 | 0.00 | 0.0% | - |
| 10 | 66667 | 0 | 0 | 0 | 0.00 | 0.0% | - |
| 11 | 66666 | 0 | 0 | 0 | 0.00 | 0.0% | - |
| 12 | 66666 | 0 | 0 | 0 | 0.00 | 0.0% | - |
| 13 | 66666 | 0 | 0 | 0 | 0.00 | 0.0% | - |
| 14 | 66666 | 0 | 0 | 0 | 0.00 | 0.0% | - |
| 15 | 66666 | 0 | 0 | 0 | 0.00 | 0.0% | - |

## burst-8p

8 x 25G ports, line-rate bursts of 32 frames to random ports, 60% average load, IMIX

Run wall times (ms): 140.7, 140.8, 140.6, 140.4, 141.2. Trace digest `179ef6b66cf9ea9b`.

Drops by reason: `queue_full` 25075.

| port | rx pkts | tx pkts | queue drops | max queue | mean queue | utilization | p99 latency |
|---:|---:|---:|---:|---:|---:|---:|---:|
| 0 | 125000 | 124852 | 3188 | 64 | 10.49 | 59.9% | 9.175 us |
| 1 | 125000 | 121063 | 2809 | 64 | 9.80 | 58.0% | 8.905 us |
| 2 | 125000 | 120279 | 3209 | 64 | 10.02 | 57.9% | 9.070 us |
| 3 | 125000 | 121397 | 2563 | 64 | 9.91 | 58.6% | 8.826 us |
| 4 | 125000 | 122911 | 3145 | 64 | 10.44 | 59.2% | 8.934 us |
| 5 | 125000 | 122202 | 4230 | 64 | 10.67 | 58.7% | 9.382 us |
| 6 | 125000 | 122674 | 3038 | 64 | 10.31 | 58.8% | 8.881 us |
| 7 | 125000 | 119547 | 2893 | 64 | 9.62 | 57.4% | 9.091 us |

## mixed-8p-flood

8 x 10G ports, 50% load, 2% broadcast (flooded), 1% to UDP discard (rule drop), 16 ACL rules, IMIX

Run wall times (ms): 163.3, 162.8, 162.9, 163.0, 163.2. Trace digest `bd0a1e571b07c935`.

Drops by reason: `rule_drop` 10050.

| port | rx pkts | tx pkts | queue drops | max queue | mean queue | utilization | p99 latency |
|---:|---:|---:|---:|---:|---:|---:|---:|
| 0 | 125000 | 138861 | 0 | 17 | 0.78 | 55.4% | 3.343 us |
| 1 | 125000 | 138612 | 0 | 16 | 0.78 | 55.4% | 3.429 us |
| 2 | 125000 | 138623 | 0 | 17 | 0.79 | 55.4% | 3.423 us |
| 3 | 125000 | 139408 | 0 | 21 | 0.82 | 55.6% | 3.545 us |
| 4 | 125000 | 138756 | 0 | 22 | 0.78 | 55.2% | 3.377 us |
| 5 | 125000 | 138643 | 0 | 17 | 0.79 | 55.6% | 3.379 us |
| 6 | 125000 | 138246 | 0 | 18 | 0.77 | 55.0% | 3.399 us |
| 7 | 125000 | 138957 | 0 | 19 | 0.78 | 55.3% | 3.420 us |
