# P4 targets (written before measuring)

Warm cache, release build, this 4-core 8 GB Kali VM, page of 100 rows.

| Operation | 100 k p95 | 1 M p95 |
|---|---|---|
| Host, method, status, time, prefix, pagination, combined filters | < 50 ms | < 150 ms |
| URL substring | < 300 ms (spec Q-02) | < 1 s |
| Batched insert | > 2 000 rows/s | > 2 000 rows/s |
| Queries while writing | within the above | within the above |
