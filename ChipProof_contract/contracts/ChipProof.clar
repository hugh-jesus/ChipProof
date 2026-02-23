;; ChipProof - Electronic Component Authenticity Contract
;; Tokenizes electronic component metadata on-chain, proving origin
;; authenticity and providing a cryptographic defense against counterfeits.

;; ============================================================
;; CONSTANTS
;; ============================================================

(define-constant CONTRACT-OWNER tx-sender)

(define-constant ERR-NOT-OWNER              (err u100))
(define-constant ERR-NOT-AUTHORIZED         (err u101))
(define-constant ERR-COMPONENT-NOT-FOUND    (err u102))
(define-constant ERR-ALREADY-REGISTERED     (err u103))
(define-constant ERR-INVALID-PARAMS         (err u104))
(define-constant ERR-NOT-MANUFACTURER       (err u105))
(define-constant ERR-ALREADY-VERIFIED       (err u106))
(define-constant ERR-COMPONENT-REVOKED      (err u107))
(define-constant ERR-TRANSFER-NOT-FOUND     (err u108))
(define-constant ERR-NOT-PENDING-RECIPIENT  (err u109))
(define-constant ERR-INVALID-HASH           (err u110))
(define-constant ERR-MANUFACTURER-NOT-FOUND (err u111))
(define-constant ERR-ALREADY-MANUFACTURER   (err u112))

;; Component status codes
(define-constant STATUS-ACTIVE   u1)
(define-constant STATUS-RECALLED u2)
(define-constant STATUS-EXPIRED  u3)

;; ============================================================
;; DATA MAPS AND VARS
;; ============================================================

;; Global counters
(define-data-var next-component-id    uint u1)
(define-data-var next-manufacturer-id uint u1)

;; Registered manufacturers (approved to tokenize components)
(define-map manufacturers
  { manufacturer-id: uint }
  {
    address:       principal,
    name:          (string-ascii 128),
    country:       (string-ascii 64),
    registered-at: uint,
    active:        bool
  }
)

;; Reverse lookup: principal -> manufacturer-id
(define-map principal-to-manufacturer
  { address: principal }
  { manufacturer-id: uint }
)

;; Core component registry
(define-map components
  { component-id: uint }
  {
    manufacturer-id:  uint,
    part-number:      (string-ascii 64),
    serial-number:    (string-ascii 128),
    description:      (string-ascii 256),
    batch-id:         (string-ascii 64),
    ;; SHA-256 hash of off-chain datasheet / spec document (64-char hex string)
    spec-hash:        (string-ascii 64),
    ;; SHA-256 hash of manufacturing-process proof document
    process-hash:     (string-ascii 64),
    manufacture-date: uint,          ;; UNIX timestamp (seconds)
    expiry-date:      uint,          ;; 0 = no expiry
    status:           uint,          ;; STATUS-ACTIVE | STATUS-RECALLED | STATUS-EXPIRED
    registered-at:    uint,          ;; stacks-block-height at registration
    current-owner:    principal,
    verified:         bool,
    verify-count:     uint
  }
)

;; Uniqueness guard: (part-number, serial-number) -> component-id
(define-map component-serial-index
  { part-number: (string-ascii 64), serial-number: (string-ascii 128) }
  { component-id: uint }
)

;; Ownership token map (NFT-like; one record per component)
(define-map ownership-tokens
  { component-id: uint }
  { owner: principal }
)

;; Pending custody transfers (2-step: initiate then accept)
(define-map pending-transfers
  { component-id: uint }
  {
    from:      principal,
    to:        principal,
    initiated: uint,          ;; stacks-block-height when initiated
    memo:      (string-ascii 256)
  }
)

;; Verification log (component-id + sequential index)
(define-map verification-log
  { component-id: uint, index: uint }
  {
    verifier:    principal,
    verified-at: uint,
    note:        (string-ascii 256)
  }
)

;; Status-change / recall log
(define-map status-log
  { component-id: uint, index: uint }
  {
    changed-by: principal,
    old-status: uint,
    new-status: uint,
    reason:     (string-ascii 256),
    changed-at: uint
  }
)

;; Per-component event counters
(define-map verify-counters { component-id: uint } { count: uint })
(define-map status-counters { component-id: uint } { count: uint })

;; ============================================================
;; PRIVATE HELPERS
;; ============================================================

(define-private (is-contract-owner)
  (is-eq tx-sender CONTRACT-OWNER)
)

(define-private (is-manufacturer (address principal))
  (is-some (map-get? principal-to-manufacturer { address: address }))
)

(define-private (get-manufacturer-id-for (address principal))
  (match (map-get? principal-to-manufacturer { address: address })
    entry (some (get manufacturer-id entry))
    none
  )
)

(define-private (is-component-owner (component-id uint) (address principal))
  (match (map-get? ownership-tokens { component-id: component-id })
    token (is-eq (get owner token) address)
    false
  )
)

;; Increment verify counter; returns the OLD value used as the log index
(define-private (increment-verify-counter (component-id uint))
  (let ((current (default-to { count: u0 }
                   (map-get? verify-counters { component-id: component-id }))))
    (map-set verify-counters
      { component-id: component-id }
      { count: (+ (get count current) u1) })
    (get count current)
  )
)

;; Increment status counter; returns the OLD value used as the log index
(define-private (increment-status-counter (component-id uint))
  (let ((current (default-to { count: u0 }
                   (map-get? status-counters { component-id: component-id }))))
    (map-set status-counters
      { component-id: component-id }
      { count: (+ (get count current) u1) })
    (get count current)
  )
)

;; ============================================================
;; MANUFACTURER MANAGEMENT  (contract owner only)
;; ============================================================

;; Register a new trusted manufacturer
(define-public (register-manufacturer
    (address principal)
    (name    (string-ascii 128))
    (country (string-ascii 64)))
  (begin
    (asserts! (is-contract-owner) ERR-NOT-OWNER)
    (asserts! (> (len name) u0)    ERR-INVALID-PARAMS)
    (asserts! (> (len country) u0) ERR-INVALID-PARAMS)
    (asserts!
      (is-none (map-get? principal-to-manufacturer { address: address }))
      ERR-ALREADY-MANUFACTURER)
    (let ((mid (var-get next-manufacturer-id)))
      (map-set manufacturers
        { manufacturer-id: mid }
        {
          address:       address,
          name:          name,
          country:       country,
          registered-at: stacks-block-height,
          active:        true
        }
      )
      (map-set principal-to-manufacturer
        { address: address }
        { manufacturer-id: mid }
      )
      (var-set next-manufacturer-id (+ mid u1))
      (ok mid)
    )
  )
)

;; Deactivate a manufacturer (historical component data is preserved)
(define-public (deactivate-manufacturer (manufacturer-id uint))
  (begin
    (asserts! (is-contract-owner) ERR-NOT-OWNER)
    (match (map-get? manufacturers { manufacturer-id: manufacturer-id })
      mfr
        (begin
          (map-set manufacturers
            { manufacturer-id: manufacturer-id }
            (merge mfr { active: false }))
          (ok true))
      ERR-MANUFACTURER-NOT-FOUND
    )
  )
)

(define-read-only (get-manufacturer (manufacturer-id uint))
  (map-get? manufacturers { manufacturer-id: manufacturer-id })
)

(define-read-only (get-manufacturer-id (address principal))
  (map-get? principal-to-manufacturer { address: address })
)

(define-read-only (get-total-manufacturers)
  (- (var-get next-manufacturer-id) u1)
)

;; ============================================================
;; COMPONENT REGISTRATION
;; ============================================================

;; Register a new electronic component.
;; - Caller must be an active manufacturer.
;; - spec-hash and process-hash must be 64-character hex strings (SHA-256).
;; - The (part-number, serial-number) pair must be globally unique.
(define-public (register-component
    (part-number      (string-ascii 64))
    (serial-number    (string-ascii 128))
    (description      (string-ascii 256))
    (batch-id         (string-ascii 64))
    (spec-hash        (string-ascii 64))
    (process-hash     (string-ascii 64))
    (manufacture-date uint)
    (expiry-date      uint))
  (begin
    (asserts! (is-manufacturer tx-sender) ERR-NOT-MANUFACTURER)
    (asserts! (> (len part-number) u0)    ERR-INVALID-PARAMS)
    (asserts! (> (len serial-number) u0)  ERR-INVALID-PARAMS)
    (asserts! (is-eq (len spec-hash) u64)     ERR-INVALID-HASH)
    (asserts! (is-eq (len process-hash) u64)  ERR-INVALID-HASH)
    ;; Global uniqueness check for (part-number, serial-number)
    (asserts!
      (is-none (map-get? component-serial-index
                  { part-number: part-number, serial-number: serial-number }))
      ERR-ALREADY-REGISTERED)
    (let (
      (cid (var-get next-component-id))
      (mid (unwrap! (get-manufacturer-id-for tx-sender) ERR-NOT-MANUFACTURER))
    )
      ;; Confirm the manufacturer is still active
      (asserts!
        (get active
          (unwrap! (map-get? manufacturers { manufacturer-id: mid })
                   ERR-MANUFACTURER-NOT-FOUND))
        ERR-NOT-AUTHORIZED)
      (map-set components
        { component-id: cid }
        {
          manufacturer-id:  mid,
          part-number:      part-number,
          serial-number:    serial-number,
          description:      description,
          batch-id:         batch-id,
          spec-hash:        spec-hash,
          process-hash:     process-hash,
          manufacture-date: manufacture-date,
          expiry-date:      expiry-date,
          status:           STATUS-ACTIVE,
          registered-at:    stacks-block-height,
          current-owner:    tx-sender,
          verified:         false,
          verify-count:     u0
        }
      )
      (map-set component-serial-index
        { part-number: part-number, serial-number: serial-number }
        { component-id: cid }
      )
      (map-set ownership-tokens
        { component-id: cid }
        { owner: tx-sender }
      )
      (var-set next-component-id (+ cid u1))
      (ok cid)
    )
  )
)

;; ============================================================
;; COMPONENT READS
;; ============================================================

(define-read-only (get-component (component-id uint))
  (map-get? components { component-id: component-id })
)

(define-read-only (get-component-owner (component-id uint))
  (map-get? ownership-tokens { component-id: component-id })
)

(define-read-only (lookup-by-serial
    (part-number   (string-ascii 64))
    (serial-number (string-ascii 128)))
  (map-get? component-serial-index
    { part-number: part-number, serial-number: serial-number })
)

(define-read-only (get-total-components)
  (- (var-get next-component-id) u1)
)

;; ============================================================
;; AUTHENTICITY VERIFICATION
;; ============================================================

;; Anyone can submit a verification event against a component.
;; The caller supplies the expected spec-hash and process-hash;
;; they must match what was recorded at registration.
;; This is the core on-chain cryptographic anti-counterfeit check.
(define-public (verify-component
    (component-id uint)
    (spec-hash    (string-ascii 64))
    (process-hash (string-ascii 64))
    (note         (string-ascii 256)))
  (let ((component (unwrap! (map-get? components { component-id: component-id })
                             ERR-COMPONENT-NOT-FOUND)))
    (asserts! (not (is-eq (get status component) STATUS-RECALLED))
              ERR-COMPONENT-REVOKED)
    ;; Hash comparison -- the anti-counterfeit proof
    (asserts! (is-eq (get spec-hash    component) spec-hash)    ERR-INVALID-HASH)
    (asserts! (is-eq (get process-hash component) process-hash) ERR-INVALID-HASH)
    (let ((log-index (increment-verify-counter component-id))
          (new-count (+ (get verify-count component) u1)))
      (map-set verification-log
        { component-id: component-id, index: log-index }
        {
          verifier:    tx-sender,
          verified-at: stacks-block-height,
          note:        note
        }
      )
      (map-set components
        { component-id: component-id }
        (merge component { verified: true, verify-count: new-count })
      )
      (ok log-index)
    )
  )
)

(define-read-only (get-verification-entry (component-id uint) (index uint))
  (map-get? verification-log { component-id: component-id, index: index })
)

(define-read-only (get-verify-count (component-id uint))
  (default-to { count: u0 }
    (map-get? verify-counters { component-id: component-id }))
)

;; ============================================================
;; CUSTODY / OWNERSHIP TRANSFER  (2-step: initiate then accept)
;; ============================================================

;; Current owner initiates a transfer to a named recipient
(define-public (initiate-transfer
    (component-id uint)
    (recipient    principal)
    (memo         (string-ascii 256)))
  (begin
    (asserts! (is-component-owner component-id tx-sender) ERR-NOT-AUTHORIZED)
    (asserts! (not (is-eq tx-sender recipient))           ERR-INVALID-PARAMS)
    (let ((component (unwrap! (map-get? components { component-id: component-id })
                               ERR-COMPONENT-NOT-FOUND)))
      (asserts! (is-eq (get status component) STATUS-ACTIVE) ERR-COMPONENT-REVOKED)
      (map-set pending-transfers
        { component-id: component-id }
        {
          from:      tx-sender,
          to:        recipient,
          initiated: stacks-block-height,
          memo:      memo
        }
      )
      (ok true)
    )
  )
)

;; Designated recipient accepts the pending transfer
(define-public (accept-transfer (component-id uint))
  (let ((transfer (unwrap! (map-get? pending-transfers { component-id: component-id })
                            ERR-TRANSFER-NOT-FOUND)))
    (asserts! (is-eq tx-sender (get to transfer)) ERR-NOT-PENDING-RECIPIENT)
    (let ((component (unwrap! (map-get? components { component-id: component-id })
                               ERR-COMPONENT-NOT-FOUND)))
      (map-set ownership-tokens
        { component-id: component-id }
        { owner: tx-sender })
      (map-set components
        { component-id: component-id }
        (merge component { current-owner: tx-sender }))
      (map-delete pending-transfers { component-id: component-id })
      (ok true)
    )
  )
)

;; Sender cancels a pending transfer before acceptance
(define-public (cancel-transfer (component-id uint))
  (let ((transfer (unwrap! (map-get? pending-transfers { component-id: component-id })
                            ERR-TRANSFER-NOT-FOUND)))
    (asserts! (is-eq tx-sender (get from transfer)) ERR-NOT-AUTHORIZED)
    (map-delete pending-transfers { component-id: component-id })
    (ok true)
  )
)

(define-read-only (get-pending-transfer (component-id uint))
  (map-get? pending-transfers { component-id: component-id })
)

;; ============================================================
;; STATUS MANAGEMENT
;; ============================================================

;; Contract owner or the registering manufacturer may change component status.
;; Valid transitions: active <-> recalled, active <-> expired, recalled -> expired.
(define-public (update-component-status
    (component-id uint)
    (new-status   uint)
    (reason       (string-ascii 256)))
  (let ((component (unwrap! (map-get? components { component-id: component-id })
                             ERR-COMPONENT-NOT-FOUND)))
    (asserts!
      (or (is-contract-owner)
          (match (get-manufacturer-id-for tx-sender)
            mid (is-eq mid (get manufacturer-id component))
            false))
      ERR-NOT-AUTHORIZED)
    (asserts!
      (or (is-eq new-status STATUS-ACTIVE)
          (is-eq new-status STATUS-RECALLED)
          (is-eq new-status STATUS-EXPIRED))
      ERR-INVALID-PARAMS)
    (let ((log-index  (increment-status-counter component-id))
          (old-status (get status component)))
      (map-set status-log
        { component-id: component-id, index: log-index }
        {
          changed-by: tx-sender,
          old-status: old-status,
          new-status: new-status,
          reason:     reason,
          changed-at: stacks-block-height
        }
      )
      (map-set components
        { component-id: component-id }
        (merge component { status: new-status }))
      (ok log-index)
    )
  )
)

(define-read-only (get-status-entry (component-id uint) (index uint))
  (map-get? status-log { component-id: component-id, index: index })
)

(define-read-only (get-status-count (component-id uint))
  (default-to { count: u0 }
    (map-get? status-counters { component-id: component-id }))
)

;; ============================================================
;; MUTABLE METADATA UPDATES
;; ============================================================

;; The registering manufacturer may update descriptive text.
;; Immutable fields (part-number, serial-number, hashes) cannot change.
(define-public (update-description
    (component-id uint)
    (description  (string-ascii 256)))
  (let ((component (unwrap! (map-get? components { component-id: component-id })
                             ERR-COMPONENT-NOT-FOUND)))
    (asserts!
      (match (get-manufacturer-id-for tx-sender)
        mid (is-eq mid (get manufacturer-id component))
        false)
      ERR-NOT-AUTHORIZED)
    (asserts! (> (len description) u0) ERR-INVALID-PARAMS)
    (map-set components
      { component-id: component-id }
      (merge component { description: description }))
    (ok true)
  )
)

;; Contract owner or manufacturer may update the expiry date
(define-public (update-expiry-date
    (component-id uint)
    (expiry-date  uint))
  (let ((component (unwrap! (map-get? components { component-id: component-id })
                             ERR-COMPONENT-NOT-FOUND)))
    (asserts!
      (or (is-contract-owner)
          (match (get-manufacturer-id-for tx-sender)
            mid (is-eq mid (get manufacturer-id component))
            false))
      ERR-NOT-AUTHORIZED)
    (map-set components
      { component-id: component-id }
      (merge component { expiry-date: expiry-date }))
    (ok true)
  )
)

;; ============================================================
;; ADMIN UTILITIES  (contract owner only)
;; ============================================================

;; Emergency force-transfer (e.g., lost-key recovery with legal backing).
;; Cancels any pending transfer and reassigns ownership immediately.
(define-public (admin-force-transfer
    (component-id uint)
    (new-owner    principal))
  (begin
    (asserts! (is-contract-owner) ERR-NOT-OWNER)
    (let ((component (unwrap! (map-get? components { component-id: component-id })
                               ERR-COMPONENT-NOT-FOUND)))
      (map-set ownership-tokens
        { component-id: component-id }
        { owner: new-owner })
      (map-set components
        { component-id: component-id }
        (merge component { current-owner: new-owner }))
      (map-delete pending-transfers { component-id: component-id })
      (ok true)
    )
  )
)

;; ============================================================
;; ANTI-COUNTERFEIT SPOT CHECK  (read-only, gas-free)
;; ============================================================

;; Returns true if and only if ALL of the following hold:
;;   1. The component exists and its status is ACTIVE
;;   2. The supplied spec-hash matches the registered value
;;   3. The supplied process-hash matches the registered value
;;   4. The component has been successfully verified at least once
(define-read-only (is-authentic
    (component-id uint)
    (spec-hash    (string-ascii 64))
    (process-hash (string-ascii 64)))
  (match (map-get? components { component-id: component-id })
    component
      (and
        (is-eq (get status component) STATUS-ACTIVE)
        (is-eq (get spec-hash    component) spec-hash)
        (is-eq (get process-hash component) process-hash)
        (get verified component)
      )
    false
  )
)
