;; title: access-control
;; version: 1.0.0
;; summary: Patient-approved access management for healthcare providers
;; description: Manages time-bound, role-based access permissions with logging and revocation support

;; Constants
(define-constant contract-owner tx-sender)
(define-constant err-owner-only (err u200))
(define-constant err-not-authorized (err u201))
(define-constant err-permission-not-found (err u202))
(define-constant err-invalid-permission (err u203))
(define-constant err-permission-exists (err u204))
(define-constant err-expired-permission (err u205))
(define-constant err-invalid-expiry (err u206))
(define-constant err-self-permission (err u207))

;; Role constants
(define-constant role-doctor u1)
(define-constant role-nurse u2)
(define-constant role-administrator u3)
(define-constant role-emergency u4)
(define-constant role-researcher u5)

;; Data Variables
(define-data-var permission-counter uint u0)
(define-data-var total-active-permissions uint u0)
(define-data-var emergency-override-enabled bool false)

;; Data Maps

;; Main access permissions mapping
(define-map access-permissions
  { patient: principal, provider: principal, record-id: uint }
  {
    permission-id: uint,
    role: uint,
    granted-at: uint,
    expires-at: uint,
    is-active: bool,
    access-count: uint
  }
)

;; Permission details by ID
(define-map permission-details
  { permission-id: uint }
  {
    patient: principal,
    provider: principal,
    record-id: uint,
    purpose: (string-ascii 100),
    granted-by: principal
  }
)

;; Provider access index - all patients a provider can access
(define-map provider-access-list
  { provider: principal }
  { patient-list: (list 50 principal), access-count: uint }
)

;; Patient's granted permissions index
(define-map patient-permissions
  { patient: principal }
  { permission-ids: (list 100 uint), total-granted: uint }
)

;; Access log for audit trail
(define-map access-log
  { permission-id: uint, timestamp: uint }
  {
    provider: principal,
    action: (string-ascii 20),
    record-id: uint,
    success: bool
  }
)

;; Emergency access requests
(define-map emergency-access
  { provider: principal, patient: principal }
  {
    requested-at: uint,
    reason: (string-ascii 200),
    approved: bool,
    expires-at: uint
  }
)

;; Revocation history
(define-map revocation-log
  { permission-id: uint }
  {
    revoked-at: uint,
    revoked-by: principal,
    reason: (string-ascii 100)
  }
)

;; Public Functions

;; Grant access permission to a healthcare provider
(define-public (grant-access (provider principal) (record-id uint) (role uint) (expires-at uint) (purpose (string-ascii 100)))
  (let
    (
      (patient tx-sender)
      (new-permission-id (+ (var-get permission-counter) u1))
      (current-height stacks-block-height)
    )
    ;; Validation
    (asserts! (not (is-eq patient provider)) err-self-permission)
    (asserts! (> expires-at current-height) err-invalid-expiry)
    (asserts! (<= role u5) err-invalid-permission)
    (asserts! (>= role u1) err-invalid-permission)
    
    ;; Check if permission already exists
    (asserts! (is-none (map-get? access-permissions { patient: patient, provider: provider, record-id: record-id }))
      err-permission-exists)
    
    ;; Create the permission
    (map-set access-permissions
      { patient: patient, provider: provider, record-id: record-id }
      {
        permission-id: new-permission-id,
        role: role,
        granted-at: current-height,
        expires-at: expires-at,
        is-active: true,
        access-count: u0
      }
    )
    
    ;; Store permission details
    (map-set permission-details
      { permission-id: new-permission-id }
      {
        patient: patient,
        provider: provider,
        record-id: record-id,
        purpose: purpose,
        granted-by: patient
      }
    )
    
    ;; Update patient permissions index
    (match (map-get? patient-permissions { patient: patient })
      existing-perms
        (map-set patient-permissions
          { patient: patient }
          {
            permission-ids: (unwrap-panic (as-max-len? (append (get permission-ids existing-perms) new-permission-id) u100)),
            total-granted: (+ (get total-granted existing-perms) u1)
          }
        )
      ;; First permission for this patient
      (map-set patient-permissions
        { patient: patient }
        { permission-ids: (list new-permission-id), total-granted: u1 }
      )
    )
    
    ;; Update provider access list
    (match (map-get? provider-access-list { provider: provider })
      existing-list
        (if (is-none (index-of (get patient-list existing-list) patient))
          (map-set provider-access-list
            { provider: provider }
            {
              patient-list: (unwrap-panic (as-max-len? (append (get patient-list existing-list) patient) u50)),
              access-count: (+ (get access-count existing-list) u1)
            }
          )
          true
        )
      ;; First patient for this provider
      (map-set provider-access-list
        { provider: provider }
        { patient-list: (list patient), access-count: u1 }
      )
    )
    
    ;; Update counters
    (var-set permission-counter new-permission-id)
    (var-set total-active-permissions (+ (var-get total-active-permissions) u1))
    
    ;; Log the grant
    (map-set access-log
      { permission-id: new-permission-id, timestamp: current-height }
      { provider: provider, action: "granted", record-id: record-id, success: true }
    )
    
    (ok new-permission-id)
  )
)

;; Revoke access permission
(define-public (revoke-access (provider principal) (record-id uint) (reason (string-ascii 100)))
  (let
    (
      (patient tx-sender)
      (permission (unwrap! (map-get? access-permissions { patient: patient, provider: provider, record-id: record-id })
        err-permission-not-found))
    )
    (asserts! (get is-active permission) err-invalid-permission)
    
    ;; Deactivate permission
    (map-set access-permissions
      { patient: patient, provider: provider, record-id: record-id }
      (merge permission { is-active: false })
    )
    
    ;; Log revocation
    (map-set revocation-log
      { permission-id: (get permission-id permission) }
      { revoked-at: stacks-block-height, revoked-by: patient, reason: reason }
    )
    
    (map-set access-log
      { permission-id: (get permission-id permission), timestamp: stacks-block-height }
      { provider: provider, action: "revoked", record-id: record-id, success: true }
    )
    
    (var-set total-active-permissions (- (var-get total-active-permissions) u1))
    
    (ok true)
  )
)

;; Record an access attempt
(define-public (record-access (patient principal) (record-id uint))
  (let
    (
      (provider tx-sender)
      (permission (unwrap! (map-get? access-permissions { patient: patient, provider: provider, record-id: record-id })
        err-permission-not-found))
      (current-height stacks-block-height)
    )
    ;; Check if permission is active and not expired
    (asserts! (get is-active permission) err-invalid-permission)
    (asserts! (< current-height (get expires-at permission)) err-expired-permission)
    
    ;; Increment access count
    (map-set access-permissions
      { patient: patient, provider: provider, record-id: record-id }
      (merge permission { access-count: (+ (get access-count permission) u1) })
    )
    
    ;; Log the access
    (map-set access-log
      { permission-id: (get permission-id permission), timestamp: current-height }
      { provider: provider, action: "accessed", record-id: record-id, success: true }
    )
    
    (ok true)
  )
)

;; Request emergency access
(define-public (request-emergency-access (patient principal) (reason (string-ascii 200)))
  (let
    (
      (provider tx-sender)
      (current-height stacks-block-height)
      (emergency-expiry (+ current-height u144)) ;; ~24 hours in blocks
    )
    (asserts! (not (is-eq patient provider)) err-self-permission)
    
    (map-set emergency-access
      { provider: provider, patient: patient }
      {
        requested-at: current-height,
        reason: reason,
        approved: (var-get emergency-override-enabled),
        expires-at: emergency-expiry
      }
    )
    
    (ok true)
  )
)

;; Extend permission expiry
(define-public (extend-permission (provider principal) (record-id uint) (new-expiry uint))
  (let
    (
      (patient tx-sender)
      (permission (unwrap! (map-get? access-permissions { patient: patient, provider: provider, record-id: record-id })
        err-permission-not-found))
    )
    (asserts! (get is-active permission) err-invalid-permission)
    (asserts! (> new-expiry stacks-block-height) err-invalid-expiry)
    (asserts! (> new-expiry (get expires-at permission)) err-invalid-expiry)
    
    (map-set access-permissions
      { patient: patient, provider: provider, record-id: record-id }
      (merge permission { expires-at: new-expiry })
    )
    
    (ok true)
  )
)

;; Read-only Functions

;; Check if provider has active access to patient record
(define-read-only (has-access (patient principal) (provider principal) (record-id uint))
  (match (map-get? access-permissions { patient: patient, provider: provider, record-id: record-id })
    permission
      (ok (and 
        (get is-active permission)
        (< stacks-block-height (get expires-at permission))
      ))
    (ok false)
  )
)

;; Get permission details
(define-read-only (get-permission (patient principal) (provider principal) (record-id uint))
  (ok (map-get? access-permissions { patient: patient, provider: provider, record-id: record-id }))
)

;; Get permission by ID
(define-read-only (get-permission-by-id (permission-id uint))
  (ok (map-get? permission-details { permission-id: permission-id }))
)

;; Get all permissions granted by a patient
(define-read-only (get-patient-permissions (patient principal))
  (ok (map-get? patient-permissions { patient: patient }))
)

;; Get provider's access list
(define-read-only (get-provider-access-list (provider principal))
  (ok (map-get? provider-access-list { provider: provider }))
)

;; Get emergency access status
(define-read-only (get-emergency-access (provider principal) (patient principal))
  (ok (map-get? emergency-access { provider: provider, patient: patient }))
)

;; Get access log entry
(define-read-only (get-access-log (permission-id uint) (timestamp uint))
  (ok (map-get? access-log { permission-id: permission-id, timestamp: timestamp }))
)

;; Get revocation details
(define-read-only (get-revocation-log (permission-id uint))
  (ok (map-get? revocation-log { permission-id: permission-id }))
)

;; Get total active permissions
(define-read-only (get-total-active-permissions)
  (ok (var-get total-active-permissions))
)

;; Check if permission is expired
(define-read-only (is-permission-expired (patient principal) (provider principal) (record-id uint))
  (match (map-get? access-permissions { patient: patient, provider: provider, record-id: record-id })
    permission (ok (>= stacks-block-height (get expires-at permission)))
    (ok true)
  )
)

