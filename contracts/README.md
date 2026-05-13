# Contracts for Lux teleport bridge protocol

Try running some of the following tasks:

```shell
npx hardhat help
npx hardhat test
REPORT_GAS=true npx hardhat test
npx hardhat node
npx hardhat ignition deploy ./ignition/modules/**.ts
```

## Production builds

Deployment CI/CD MUST set `HARDHAT_PRODUCTION_BUILD=1` when compiling
the artifact set that ships to mainnet / testnet. This positive override
forces exclusion of every `test-contracts/*.sol` (MockVerifier,
NonPQP3QStub, StrictPQProfileGateHarness, ...) regardless of any
`HARDHAT_INCLUDE_TEST_CONTRACTS=1` or `npm_lifecycle_event=test` that
may leak in from a parent monorepo workspace (e.g. `pnpm -w test`).

```shell
HARDHAT_PRODUCTION_BUILD=1 npx hardhat compile
```

See `hardhat.config.ts` (Red round 5 finding B6).

