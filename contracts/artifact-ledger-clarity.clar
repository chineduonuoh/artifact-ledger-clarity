;; holdings-matrix
;; ========================================
;; SYSTEM RESPONSE CODES
;; ========================================
(define-constant ERR_ARTIFACT_MISSING (err u301))
(define-constant ERR_ARTIFACT_EXISTS (err u302))
(define-constant ERR_INVALID_ID (err u303))
(define-constant ERR_METRIC_BOUNDS (err u304))
(define-constant ERR_NO_AUTH (err u305))
(define-constant ERR_LOCATION_INVALID (err u306))
(define-constant ERR_OP_RESTRICTED (err u307))
(define-constant ERR_PERMISSION_FAIL (err u308))
(define-constant ERR_BAD_CREDENTIALS (err u309))
(define-constant ERR_PRINCIPAL_CHECK_FAIL (err u310))
(define-constant ERR_ALREADY_MONITORED (err u311))
(define-constant ERR_NOT_MONITORED (err u312))

;; ========================================
;; PRIMARY AUTHORITY
;; ========================================
(define-constant SYSTEM_AUTHORITY tx-sender)

;; ========================================
;; STATE TRACKING
;; ========================================
(define-data-var total-artifacts-count uint u0)

;; ========================================
;; STORAGE STRUCTURES
;; ========================================

(define-map artifact-ledger
  { artifact-id: uint }
  {
    artifact-label: (string-ascii 64),
    custodian: principal,
    mass-in-grams: uint,
    ledger-entry-height: uint,
    source-location: (string-ascii 32),
    classification-notes: (string-ascii 128),
    tag-collection: (list 10 (string-ascii 32))
  }
)

(define-map custodian-tracking
  { custodian-address: principal, artifact-id: uint }
  {
    tracking-initiated: uint,
    tracking-updated: uint
  }
)

(define-map authorization-ledger
  { artifact-id: uint, authorized-party: principal }
  {
    has-authorization: bool,
    authorized-by: principal,
    authorization-height: uint
  }
)

;; ========================================
;; QUERY UTILITIES
;; ========================================

(define-read-only (retrieve-artifact-data (id uint))
  (map-get? artifact-ledger { artifact-id: id })
)

(define-read-only (retrieve-total-count)
  (ok (var-get total-artifacts-count))
)

(define-read-only (check-custodian-match (id uint) (addr principal))
  (match (map-get? artifact-ledger { artifact-id: id })
    record (ok (is-eq (get custodian record) addr))
    ERR_ARTIFACT_MISSING
  )
)

(define-read-only (retrieve-artifact-mass (id uint))
  (match (map-get? artifact-ledger { artifact-id: id })
    record (ok (get mass-in-grams record))
    ERR_ARTIFACT_MISSING
  )
)

(define-read-only (check-authorization-status (id uint) (addr principal))
  (ok (verify-authorization-internal id addr))
)

(define-read-only (check-tracking-status (id uint) (addr principal))
  (ok (is-some (map-get? custodian-tracking { custodian-address: addr, artifact-id: id })))
)

(define-read-only (retrieve-artifact-custodian (id uint))
  (match (map-get? artifact-ledger { artifact-id: id })
    record (ok (get custodian record))
    ERR_ARTIFACT_MISSING
  )
)

(define-read-only (retrieve-artifact-location (id uint))
  (match (map-get? artifact-ledger { artifact-id: id })
    record (ok (get source-location record))
    ERR_ARTIFACT_MISSING
  )
)

(define-read-only (retrieve-classification-notes (id uint))
  (match (map-get? artifact-ledger { artifact-id: id })
    record (ok (get classification-notes record))
    ERR_ARTIFACT_MISSING
  )
)

(define-read-only (retrieve-tag-collection (id uint))
  (match (map-get? artifact-ledger { artifact-id: id })
    record (ok (get tag-collection record))
    ERR_ARTIFACT_MISSING
  )
)

(define-read-only (retrieve-entry-height (id uint))
  (match (map-get? artifact-ledger { artifact-id: id })
    record (ok (get ledger-entry-height record))
    ERR_ARTIFACT_MISSING
  )
)

;; ========================================
;; INTERNAL VERIFICATION LOGIC
;; ========================================

(define-private (artifact-registered (id uint))
  (is-some (map-get? artifact-ledger { artifact-id: id }))
)

(define-private (verify-custodian-internal (id uint) (addr principal))
  (match (map-get? artifact-ledger { artifact-id: id })
    record (is-eq (get custodian record) addr)
    false
  )
)

(define-private (valid-principal-check (addr principal))
  (not (is-eq addr 'ST000000000000000000002AMW42H))
)

(define-private (verify-authorization-internal (id uint) (addr principal))
  (match (map-get? authorization-ledger { artifact-id: id, authorized-party: addr })
    auth-record (get has-authorization auth-record)
    false
  )
)

(define-private (extract-mass-value (id uint))
  (default-to u0 
    (get mass-in-grams 
      (map-get? artifact-ledger { artifact-id: id })
    )
  )
)

;; ========================================
;; TAG VALIDATION SUBSYSTEM
;; ========================================

(define-private (validate-tag (tag (string-ascii 32)))
  (and 
    (> (len tag) u0)
    (< (len tag) u33)
  )
)

(define-private (validate-tag-list (tags (list 10 (string-ascii 32))))
  (and
    (> (len tags) u0)
    (<= (len tags) u10)
    (is-eq (len (filter validate-tag tags)) (len tags))
  )
)

;; ========================================
;; ARTIFACT REGISTRATION
;; ========================================

(define-public (register-new-artifact 
  (label (string-ascii 64)) 
  (mass uint) 
  (location (string-ascii 32)) 
  (notes (string-ascii 128)) 
  (tags (list 10 (string-ascii 32))))
  (let
    (
      (new-id (+ (var-get total-artifacts-count) u1))
    )
    (asserts! (> (len label) u0) ERR_INVALID_ID)
    (asserts! (< (len label) u65) ERR_INVALID_ID)
    (asserts! (> mass u0) ERR_METRIC_BOUNDS)
    (asserts! (< mass u1000000000) ERR_METRIC_BOUNDS)
    (asserts! (> (len location) u0) ERR_LOCATION_INVALID)
    (asserts! (< (len location) u33) ERR_LOCATION_INVALID)
    (asserts! (> (len notes) u0) ERR_INVALID_ID)
    (asserts! (< (len notes) u129) ERR_INVALID_ID)
    (asserts! (validate-tag-list tags) ERR_INVALID_ID)

    (map-insert artifact-ledger
      { artifact-id: new-id }
      {
        artifact-label: label,
        custodian: tx-sender,
        mass-in-grams: mass,
        ledger-entry-height: block-height,
        source-location: location,
        classification-notes: notes,
        tag-collection: tags
      }
    )

    (map-insert authorization-ledger
      { artifact-id: new-id, authorized-party: tx-sender }
      { 
        has-authorization: true,
        authorized-by: tx-sender,
        authorization-height: block-height
      }
    )

    (var-set total-artifacts-count new-id)
    (ok new-id)
  )
)

;; ========================================
;; TRACKING MANAGEMENT
;; ========================================

(define-public (initiate-tracking (id uint))
  (let
    (
      (record (unwrap! (map-get? artifact-ledger { artifact-id: id }) ERR_ARTIFACT_MISSING))
    )
    (asserts! (artifact-registered id) ERR_ARTIFACT_MISSING)
    (asserts! (verify-authorization-internal id tx-sender) ERR_PERMISSION_FAIL)
    (asserts! (not (is-some (map-get? custodian-tracking { custodian-address: tx-sender, artifact-id: id }))) ERR_ALREADY_MONITORED)

    (map-insert custodian-tracking
      { custodian-address: tx-sender, artifact-id: id }
      {
        tracking-initiated: block-height,
        tracking-updated: block-height
      }
    )
    (ok true)
  )
)

(define-public (terminate-tracking (id uint))
  (let
    (
      (record (unwrap! (map-get? artifact-ledger { artifact-id: id }) ERR_ARTIFACT_MISSING))
    )
    (asserts! (artifact-registered id) ERR_ARTIFACT_MISSING)
    (asserts! (is-some (map-get? custodian-tracking { custodian-address: tx-sender, artifact-id: id })) ERR_NOT_MONITORED)

    (map-delete custodian-tracking { custodian-address: tx-sender, artifact-id: id })
    (ok true)
  )
)

(define-read-only (query-tracking (id uint))
  (ok (is-some (map-get? custodian-tracking { custodian-address: tx-sender, artifact-id: id })))
)

;; ========================================
;; AUTHORIZATION CONTROL
;; ========================================

(define-public (provide-authorization (id uint) (party principal))
  (let
    (
      (record (unwrap! (map-get? artifact-ledger { artifact-id: id }) ERR_ARTIFACT_MISSING))
    )
    (asserts! (artifact-registered id) ERR_ARTIFACT_MISSING)
    (asserts! (verify-custodian-internal id tx-sender) ERR_NO_AUTH)
    (asserts! (not (is-eq party tx-sender)) ERR_BAD_CREDENTIALS)

    (map-set authorization-ledger
      { artifact-id: id, authorized-party: party }
      { 
        has-authorization: true,
        authorized-by: tx-sender,
        authorization-height: block-height
      }
    )
    (ok true)
  )
)

(define-public (withdraw-authorization (id uint) (party principal))
  (let
    (
      (record (unwrap! (map-get? artifact-ledger { artifact-id: id }) ERR_ARTIFACT_MISSING))
      (auth-record (unwrap! (map-get? authorization-ledger { artifact-id: id, authorized-party: party }) ERR_NO_AUTH))
    )
    (asserts! (artifact-registered id) ERR_ARTIFACT_MISSING)
    (asserts! (verify-custodian-internal id tx-sender) ERR_NO_AUTH)
    (asserts! (not (is-eq party tx-sender)) ERR_BAD_CREDENTIALS)

    (map-delete authorization-ledger { artifact-id: id, authorized-party: party })

    (if (is-some (map-get? custodian-tracking { custodian-address: party, artifact-id: id }))
      (map-delete custodian-tracking { custodian-address: party, artifact-id: id })
      true
    )
    (ok true)
  )
)

(define-read-only (query-authorization (id uint) (party principal))
  (ok (verify-authorization-internal id party))
)

;; ========================================
;; CUSTODIAN OPERATIONS
;; ========================================

(define-public (reassign-custodian (id uint) (new-custodian principal))
  (let
    (
      (record (unwrap! (map-get? artifact-ledger { artifact-id: id }) ERR_ARTIFACT_MISSING))
    )
    (asserts! (artifact-registered id) ERR_ARTIFACT_MISSING)
    (asserts! (verify-custodian-internal id tx-sender) ERR_NO_AUTH)
    (asserts! (not (is-eq new-custodian tx-sender)) ERR_BAD_CREDENTIALS)
    (asserts! (valid-principal-check new-custodian) ERR_PRINCIPAL_CHECK_FAIL)

    (map-set artifact-ledger
      { artifact-id: id }
      (merge record { custodian: new-custodian })
    )

    (map-set authorization-ledger
      { artifact-id: id, authorized-party: new-custodian }
      {
        has-authorization: true,
        authorized-by: tx-sender,
        authorization-height: block-height
      }
    )
    (ok true)
  )
)

;; ========================================
;; ARTIFACT MODIFICATION
;; ========================================

(define-public (modify-artifact-record 
  (id uint) 
  (new-label (string-ascii 64)) 
  (new-mass uint) 
  (new-location (string-ascii 32)) 
  (new-notes (string-ascii 128)) 
  (new-tags (list 10 (string-ascii 32))))
  (let
    (
      (record (unwrap! (map-get? artifact-ledger { artifact-id: id }) ERR_ARTIFACT_MISSING))
    )
    (asserts! (artifact-registered id) ERR_ARTIFACT_MISSING)
    (asserts! (is-eq (get custodian record) tx-sender) ERR_NO_AUTH)
    (asserts! (> (len new-label) u0) ERR_INVALID_ID)
    (asserts! (< (len new-label) u65) ERR_INVALID_ID)
    (asserts! (> new-mass u0) ERR_METRIC_BOUNDS)
    (asserts! (< new-mass u1000000000) ERR_METRIC_BOUNDS)
    (asserts! (> (len new-location) u0) ERR_LOCATION_INVALID)
    (asserts! (< (len new-location) u33) ERR_LOCATION_INVALID)
    (asserts! (> (len new-notes) u0) ERR_INVALID_ID)
    (asserts! (< (len new-notes) u129) ERR_INVALID_ID)
    (asserts! (validate-tag-list new-tags) ERR_INVALID_ID)

    (map-set artifact-ledger
      { artifact-id: id }
      (merge record { 
        artifact-label: new-label, 
        mass-in-grams: new-mass, 
        source-location: new-location, 
        classification-notes: new-notes, 
        tag-collection: new-tags 
      })
    )
    (ok true)
  )
)

;; ========================================
;; ARTIFACT REMOVAL
;; ========================================

(define-public (remove-artifact-record (id uint))
  (let
    (
      (record (unwrap! (map-get? artifact-ledger { artifact-id: id }) ERR_ARTIFACT_MISSING))
    )
    (asserts! (artifact-registered id) ERR_ARTIFACT_MISSING)
    (asserts! (is-eq (get custodian record) tx-sender) ERR_NO_AUTH)

    (map-delete artifact-ledger { artifact-id: id })
    (ok true)
  )
)

;; ========================================
;; ADVANCED VERIFICATION PROTOCOLS
;; ========================================

(define-public (execute-verification-protocol (id uint) (code uint) (category (string-ascii 32)))
  (let
    (
      (record (unwrap! (map-get? artifact-ledger { artifact-id: id }) ERR_ARTIFACT_MISSING))
      (auth-record (unwrap! (map-get? authorization-ledger { artifact-id: id, authorized-party: tx-sender }) ERR_PERMISSION_FAIL))
      (hash-result (+ id block-height (get mass-in-grams record)))
    )
    (asserts! (artifact-registered id) ERR_ARTIFACT_MISSING)
    (asserts! (verify-authorization-internal id tx-sender) ERR_PERMISSION_FAIL)
    (asserts! (> (len category) u0) ERR_INVALID_ID)
    (asserts! (< (len category) u33) ERR_INVALID_ID)
    (asserts! (> code u0) ERR_BAD_CREDENTIALS)

    (asserts! (is-eq (mod hash-result u1000) (mod code u1000)) ERR_BAD_CREDENTIALS)

    (map-set authorization-ledger
      { artifact-id: id, authorized-party: tx-sender }
      (merge auth-record { authorization-height: block-height })
    )

    (ok hash-result)
  )
)

;; ========================================
;; AUDIT TRAIL GENERATION
;; ========================================

(define-public (create-audit-entry (id uint) (interaction (string-ascii 32)) (documentation (string-ascii 96)))
  (let
    (
      (record (unwrap! (map-get? artifact-ledger { artifact-id: id }) ERR_ARTIFACT_MISSING))
    )
    (asserts! (artifact-registered id) ERR_ARTIFACT_MISSING)
    (asserts! (verify-authorization-internal id tx-sender) ERR_PERMISSION_FAIL)
    (asserts! (> (len interaction) u0) ERR_INVALID_ID)
    (asserts! (< (len interaction) u33) ERR_INVALID_ID)
    (asserts! (> (len documentation) u0) ERR_INVALID_ID)
    (asserts! (< (len documentation) u97) ERR_INVALID_ID)

    (map-set authorization-ledger
      { artifact-id: id, authorized-party: tx-sender }
      { 
        has-authorization: true,
        authorized-by: tx-sender,
        authorization-height: block-height
      }
    )

    (ok block-height)
  )
)

;; ========================================
;; INTEGRITY VALIDATION
;; ========================================

(define-public (validate-artifact-integrity (id uint))
  (let
    (
      (record (unwrap! (map-get? artifact-ledger { artifact-id: id }) ERR_ARTIFACT_MISSING))
      (custodian-auth (map-get? authorization-ledger { artifact-id: id, authorized-party: (get custodian record) }))
    )
    (asserts! (artifact-registered id) ERR_ARTIFACT_MISSING)
    (asserts! (verify-custodian-internal id tx-sender) ERR_NO_AUTH)

    (asserts! (is-some custodian-auth) ERR_PERMISSION_FAIL)
    (asserts! (and (> (len (get artifact-label record)) u0) (< (len (get artifact-label record)) u65)) ERR_INVALID_ID)
    (asserts! (and (> (get mass-in-grams record) u0) (< (get mass-in-grams record) u1000000000)) ERR_METRIC_BOUNDS)
    (asserts! (and (> (len (get source-location record)) u0) (< (len (get source-location record)) u33)) ERR_LOCATION_INVALID)
    (asserts! (and (> (len (get classification-notes record)) u0) (< (len (get classification-notes record)) u129)) ERR_INVALID_ID)
    (asserts! (validate-tag-list (get tag-collection record)) ERR_INVALID_ID)

    (ok true)
  )
)

;; ========================================
;; EMERGENCY OPERATIONS
;; ========================================

(define-public (emergency-custodian-override (id uint) (emergency-custodian principal) (justification (string-ascii 64)))
  (let
    (
      (record (unwrap! (map-get? artifact-ledger { artifact-id: id }) ERR_ARTIFACT_MISSING))
    )
    (asserts! (is-eq tx-sender SYSTEM_AUTHORITY) ERR_NO_AUTH)
    (asserts! (artifact-registered id) ERR_ARTIFACT_MISSING)
    (asserts! (valid-principal-check emergency-custodian) ERR_PRINCIPAL_CHECK_FAIL)
    (asserts! (> (len justification) u0) ERR_INVALID_ID)
    (asserts! (< (len justification) u65) ERR_INVALID_ID)
    (asserts! (not (is-eq emergency-custodian (get custodian record))) ERR_BAD_CREDENTIALS)

    (map-set artifact-ledger
      { artifact-id: id }
      (merge record { custodian: emergency-custodian })
    )

    (map-set authorization-ledger
      { artifact-id: id, authorized-party: emergency-custodian }
      {
        has-authorization: true,
        authorized-by: SYSTEM_AUTHORITY,
        authorization-height: block-height
      }
    )
    (ok true)
  )
)

;; ========================================
;; MASS REVOCATION
;; ========================================

(define-public (revoke-all-authorizations (id uint))
  (let
    (
      (record (unwrap! (map-get? artifact-ledger { artifact-id: id }) ERR_ARTIFACT_MISSING))
    )
    (asserts! (artifact-registered id) ERR_ARTIFACT_MISSING)
    (asserts! (verify-custodian-internal id tx-sender) ERR_NO_AUTH)

    (map-set authorization-ledger
      { artifact-id: id, authorized-party: tx-sender }
      { 
        has-authorization: true,
        authorized-by: tx-sender,
        authorization-height: block-height
      }
    )
    (ok true)
  )
)

