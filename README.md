# ChipProof

A Stacks smart contract that tokenizes electronic component metadata on-chain, proving origin authenticity and providing a cryptographic defense against counterfeits. Manufacturers register components with SHA-256 document hashes tied to their part and serial numbers; anyone can verify a component's authenticity by supplying the matching hashes.

---

## Features

- **Manufacturer registry** — Contract owner approves and manages trusted manufacturers.
- **Component tokenization** — Each component receives a unique on-chain ID with immutable identifiers (part number, serial number, spec hash, process hash).
- **Cryptographic anti-counterfeit verification** — Verification requires supplying the exact SHA-256 hashes recorded at registration. A mismatch fails on-chain.
- **2-step custody transfers** — Ownership moves only when the designated recipient explicitly accepts.
- **Verification log** — Every verification event is permanently recorded with verifier, block height, and an optional note.
- **Status management** — Components can be marked active, recalled, or expired, with a full audit trail.
- **Read-only spot check** — `is-authentic` allows gas-free authenticity queries from any off-chain client.
- **Admin utilities** — Emergency force-transfer for lost-key recovery scenarios.

---

## Contract Functions

### Manufacturer Management

| Function | Parameters | Purpose |
|---|---|---|
| `register-manufacturer` | `address principal`, `name string-ascii(128)`, `country string-ascii(64)` | Contract owner registers a new trusted manufacturer. Returns the assigned manufacturer ID. |
| `deactivate-manufacturer` | `manufacturer-id uint` | Contract owner deactivates a manufacturer. Existing component records are preserved. |
| `get-manufacturer` | `manufacturer-id uint` | Returns the manufacturer record for a given ID. |
| `get-manufacturer-id` | `address principal` | Returns the manufacturer ID associated with a principal. |
| `get-total-manufacturers` | — | Returns the total number of registered manufacturers. |

---

### Component Registration

| Function | Parameters | Purpose |
|---|---|---|
| `register-component` | `part-number string-ascii(64)`, `serial-number string-ascii(128)`, `description string-ascii(256)`, `batch-id string-ascii(64)`, `spec-hash string-ascii(64)`, `process-hash string-ascii(64)`, `manufacture-date uint`, `expiry-date uint` | Registers a new component. Caller must be an active manufacturer. `spec-hash` and `process-hash` must be 64-character hex-encoded SHA-256 digests. The `(part-number, serial-number)` pair must be globally unique. Returns the assigned component ID. |

---

### Component Reads

| Function | Parameters | Purpose |
|---|---|---|
| `get-component` | `component-id uint` | Returns the full component record. |
| `get-component-owner` | `component-id uint` | Returns the current owner of a component. |
| `lookup-by-serial` | `part-number string-ascii(64)`, `serial-number string-ascii(128)` | Resolves a part/serial pair to a component ID. |
| `get-total-components` | — | Returns the total number of registered components. |

---

### Authenticity Verification

| Function | Parameters | Purpose |
|---|---|---|
| `verify-component` | `component-id uint`, `spec-hash string-ascii(64)`, `process-hash string-ascii(64)`, `note string-ascii(256)` | Submits a verification event. Hashes must match the registered values exactly. Records the verifier, block height, and note. Returns the verification log index. |
| `get-verification-entry` | `component-id uint`, `index uint` | Returns a specific verification log entry. |
| `get-verify-count` | `component-id uint` | Returns the total number of verification events for a component. |
| `is-authentic` | `component-id uint`, `spec-hash string-ascii(64)`, `process-hash string-ascii(64)` | Read-only spot check. Returns `true` only if the component is active, both hashes match, and the component has been verified at least once. |

---

### Custody Transfers

| Function | Parameters | Purpose |
|---|---|---|
| `initiate-transfer` | `component-id uint`, `recipient principal`, `memo string-ascii(256)` | Current owner initiates a transfer to a named recipient. Component must be active. |
| `accept-transfer` | `component-id uint` | Designated recipient accepts the pending transfer and takes ownership. |
| `cancel-transfer` | `component-id uint` | Initiating owner cancels a pending transfer before acceptance. |
| `get-pending-transfer` | `component-id uint` | Returns the pending transfer record for a component, if any. |

---

### Status Management

| Function | Parameters | Purpose |
|---|---|---|
| `update-component-status` | `component-id uint`, `new-status uint`, `reason string-ascii(256)` | Contract owner or the registering manufacturer updates a component's status (`1` = active, `2` = recalled, `3` = expired). Records an audit entry. Returns the status log index. |
| `get-status-entry` | `component-id uint`, `index uint` | Returns a specific status log entry. |
| `get-status-count` | `component-id uint` | Returns the total number of status change events for a component. |

---

### Metadata Updates

| Function | Parameters | Purpose |
|---|---|---|
| `update-description` | `component-id uint`, `description string-ascii(256)` | Registering manufacturer updates the component description. Immutable fields (part number, serial number, hashes) cannot be changed. |
| `update-expiry-date` | `component-id uint`, `expiry-date uint` | Contract owner or registering manufacturer updates the expiry timestamp. Set to `0` for no expiry. |

---

### Admin Utilities

| Function | Parameters | Purpose |
|---|---|---|
| `admin-force-transfer` | `component-id uint`, `new-owner principal` | Contract owner immediately reassigns ownership, cancelling any pending transfer. Intended for lost-key recovery with legal backing. |

---

## Error Codes

| Code | Constant | Meaning |
|---|---|---|
| `u100` | `ERR-NOT-OWNER` | Caller is not the contract owner. |
| `u101` | `ERR-NOT-AUTHORIZED` | Caller lacks permission for this action. |
| `u102` | `ERR-COMPONENT-NOT-FOUND` | No component exists with the given ID. |
| `u103` | `ERR-ALREADY-REGISTERED` | The part/serial combination is already registered. |
| `u104` | `ERR-INVALID-PARAMS` | One or more parameters are invalid or empty. |
| `u105` | `ERR-NOT-MANUFACTURER` | Caller is not a registered manufacturer. |
| `u106` | `ERR-ALREADY-VERIFIED` | Reserved for future use. |
| `u107` | `ERR-COMPONENT-REVOKED` | Component is recalled or inactive. |
| `u108` | `ERR-TRANSFER-NOT-FOUND` | No pending transfer exists for the component. |
| `u109` | `ERR-NOT-PENDING-RECIPIENT` | Caller is not the designated transfer recipient. |
| `u110` | `ERR-INVALID-HASH` | Hash is not a 64-character hex string or does not match. |
| `u111` | `ERR-MANUFACTURER-NOT-FOUND` | No manufacturer exists with the given ID. |
| `u112` | `ERR-ALREADY-MANUFACTURER` | The address is already registered as a manufacturer. |

---

## Installation

### Prerequisites

- [Clarinet](https://github.com/hirosystems/clarinet) v2 or later
- [Node.js](https://nodejs.org/) 18 or later (optional, for front-end tooling)
- A [Hiro Wallet](https://wallet.hiro.so/) or compatible Stacks wallet for mainnet/testnet deployment

### Install Clarinet

```bash
# macOS
brew install clarinet

# Linux / WSL
curl -L https://github.com/hirosystems/clarinet/releases/latest/download/clarinet-linux-x64-glibc.tar.gz | tar xz
sudo mv clarinet /usr/local/bin
```

Verify the installation:

```bash
clarinet --version
```

### Clone and Set Up the Project

```bash
git clone https://github.com/your-org/chipproof.git
cd chipproof
```

The contract file should be placed at:

```
contracts/chip-proof.clar
```

Register it in `Clarinet.toml`:

```toml
[contracts.chip-proof]
path = "contracts/chip-proof.clar"
```

---

## Running Tests

```bash
clarinet test
```

To run the Clarinet REPL for interactive exploration:

```bash
clarinet console
```

Example REPL session:

```
>> (contract-call? .chip-proof get-total-components)
(ok u0)
```

---

## Deployment

### Testnet

1. Configure your deployer account in `settings/Testnet.toml` with a funded STX address.
2. Deploy:

```bash
clarinet deployments apply --testnet
```

3. Confirm the contract address in the [Stacks Explorer](https://explorer.hiro.so/?chain=testnet).

### Mainnet

1. Configure your deployer account in `settings/Mainnet.toml`. Ensure the address holds sufficient STX for deployment fees.
2. Deploy:

```bash
clarinet deployments apply --mainnet
```

3. Confirm the deployment on the [Stacks Explorer](https://explorer.hiro.so/).

---

## Usage Overview

### 1. Register a manufacturer (contract owner)

```clarity
(contract-call? .chip-proof register-manufacturer
  'SP2J6ZY48GV1EZ5V2V5RB9MP66SW86PYKKNRV9EJ
  "Acme Semiconductor"
  "US")
```

### 2. Register a component (manufacturer)

Compute SHA-256 hashes of your datasheet and manufacturing-process document off-chain, then submit:

```clarity
(contract-call? .chip-proof register-component
  "ACME-MCU-32"
  "SN-00000001"
  "32-bit microcontroller, 256KB flash"
  "BATCH-2024-Q1"
  "a3f1...64hexchars...b2c9"
  "d4e8...64hexchars...f501"
  u1700000000
  u0)
```

### 3. Verify a component (anyone)

```clarity
(contract-call? .chip-proof verify-component
  u1
  "a3f1...64hexchars...b2c9"
  "d4e8...64hexchars...f501"
  "Inspected at warehouse B")
```

### 4. Spot-check authenticity (read-only, no gas)

```clarity
(contract-call? .chip-proof is-authentic
  u1
  "a3f1...64hexchars...b2c9"
  "d4e8...64hexchars...f501")
```

Returns `true` if the component is active, hashes match, and it has been verified at least once.

---

## Security Considerations

- **Immutable identifiers** — `part-number`, `serial-number`, `spec-hash`, and `process-hash` are set at registration and can never be changed. Authenticity proofs remain stable.
- **Hash integrity** — `verify-component` and `is-authentic` both require exact hash matches. Any tampered document produces a different hash and fails the check.
- **2-step transfers** — Custody cannot be transferred without the recipient's explicit on-chain acceptance, preventing accidental or malicious reassignment.
- **Manufacturer deactivation** — Deactivating a manufacturer prevents new registrations but preserves all historical component and verification data.
- **Admin force-transfer** — The emergency override is restricted to the contract owner and should only be exercised with appropriate legal authorization. The `CONTRACT-OWNER` constant is bound at deployment time and cannot be changed.

---

## License

MIT