# RF-07D single-node capacity assessment

Issue [#7](https://github.com/TravisMa07/ResponseForge/issues/7) includes an upstream-derived deployment profile. Before asking an operator to provision the manager, indexer and dashboard, report what the selected Docker engine can establish about their standalone resource requirements. Start from the verified PR #30 merge `5e2197c8d70fba04c4b10b7cb24b75fe85ee8361`.

## Frozen behavior

`wazuh_prepare.py capacity --target FILE --output FILE` accepts the private context, Unix endpoint and engine ID used by the image preflight. Inspect the named context first. Only if its endpoint matches exactly, read daemon info using that socket directly. Check the engine ID and fail on server errors, command failures or malformed measurements. Produce a new private, bounded report. The CLI only prints whether the assessment completed. Available CPU and RAM denote reported allocation, not workload headroom.

The independent test lane checks exact boundaries of four cores and 8,000,000,000 bytes (decimal GB), Linux daemon OS, and AMD64/ARM64 aliases. Positive integers exclude booleans. Report unsupported or below-minimum measurements per field. A connection or identity failure invalidates the assessment. Disk free at the engine data root and the Linux VM's `vm.max_map_count` remain unknown. Host OS support and combined Shuffle/Wazuh capacity require separate evidence. Even a complete CPU/RAM check keeps deployment readiness false. Existing deployment blockers stay in force.

The upstream single-node figures also specify 50 GB of storage and a kernel map limit of at least 262144. The read-only CLI queries only context metadata and engine info. Offline tests use synthetic process responses. [Wazuh Docker requirements](https://documentation.wazuh.com/current/deployment-options/docker/wazuh-container.html)
