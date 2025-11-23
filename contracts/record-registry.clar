;; title: record-registry
;; version: 1.0.0
;; summary: Secure storage for encrypted patient health records
;; description: Manages encrypted health records with versioning, metadata, and audit trails

;; Constants
(define-constant contract-owner tx-sender)
(define-constant err-owner-only (err u100))
(define-constant err-not-authorized (err u101))
(define-constant err-record-not-found (err u102))
(define-constant err-invalid-record (err u103))
(define-constant err-record-exists (err u104))
(define-constant err-invalid-version (err u105))
(define-constant err-empty-data (err u106))

;; Data Variables
(define-data-var record-counter uint u0)
(define-data-var total-patients uint u0)

;; Data Maps
;; Main record storage with encrypted data
(define-map health-records
  { record-id: uint }
  {
    patient: principal,
    encrypted-data: (string-ascii 500),
    record-type: (string-ascii 50),
    created-at: uint,
    updated-at: uint,
    version: uint,
    is-active: bool
  }
)

;; Patient record index - maps patient to their record IDs
(define-map patient-records
  { patient: principal }
  { record-ids: (list 100 uint), record-count: uint }
)

;; Record version history
(define-map record-versions
  { record-id: uint, version: uint }
  {
    encrypted-data: (string-ascii 500),
    updated-at: uint,
    updated-by: principal
  }
)

;; Record metadata for additional information
(define-map record-metadata
  { record-id: uint }
  {
    file-hash: (string-ascii 64),
    size: uint,
    notes: (string-ascii 200)
  }
)

;; Audit log for record access and modifications
(define-map audit-log
  { record-id: uint, timestamp: uint }
  {
    action: (string-ascii 20),
    actor: principal,
    details: (string-ascii 100)
  }
)

;; Public Functions

;; Create a new health record
(define-public (create-record (encrypted-data (string-ascii 500)) (record-type (string-ascii 50)) (file-hash (string-ascii 64)) (notes (string-ascii 200)))
  (let
    (
      (new-record-id (+ (var-get record-counter) u1))
      (patient tx-sender)
      (current-height stacks-block-height)
    )
    ;; Validate inputs
    (asserts! (> (len encrypted-data) u0) err-empty-data)
    (asserts! (> (len record-type) u0) err-invalid-record)
    
    ;; Create the record
    (map-set health-records
      { record-id: new-record-id }
      {
        patient: patient,
        encrypted-data: encrypted-data,
        record-type: record-type,
        created-at: current-height,
        updated-at: current-height,
        version: u1,
        is-active: true
      }
    )
    
    ;; Store metadata
    (map-set record-metadata
      { record-id: new-record-id }
      { file-hash: file-hash, size: (len encrypted-data), notes: notes }
    )
    
    ;; Update patient records index
    (match (map-get? patient-records { patient: patient })
      existing-records
        (map-set patient-records
          { patient: patient }
          {
            record-ids: (unwrap-panic (as-max-len? (append (get record-ids existing-records) new-record-id) u100)),
            record-count: (+ (get record-count existing-records) u1)
          }
        )
      ;; First record for this patient
      (map-set patient-records
        { patient: patient }
        { record-ids: (list new-record-id), record-count: u1 }
      )
    )
    
    ;; Log the creation
    (map-set audit-log
      { record-id: new-record-id, timestamp: current-height }
      { action: "created", actor: patient, details: record-type }
    )
    
    ;; Update counters
    (var-set record-counter new-record-id)
    (if (is-none (map-get? patient-records { patient: patient }))
      (var-set total-patients (+ (var-get total-patients) u1))
      true
    )
    
    (ok new-record-id)
  )
)

;; Update an existing health record
(define-public (update-record (record-id uint) (encrypted-data (string-ascii 500)) (notes (string-ascii 200)))
  (let
    (
      (record (unwrap! (map-get? health-records { record-id: record-id }) err-record-not-found))
      (new-version (+ (get version record) u1))
      (current-height stacks-block-height)
    )
    ;; Only record owner can update
    (asserts! (is-eq tx-sender (get patient record)) err-not-authorized)
    (asserts! (get is-active record) err-invalid-record)
    (asserts! (> (len encrypted-data) u0) err-empty-data)
    
    ;; Store current version in history
    (map-set record-versions
      { record-id: record-id, version: (get version record) }
      {
        encrypted-data: (get encrypted-data record),
        updated-at: (get updated-at record),
        updated-by: (get patient record)
      }
    )
    
    ;; Update the main record
    (map-set health-records
      { record-id: record-id }
      (merge record {
        encrypted-data: encrypted-data,
        updated-at: current-height,
        version: new-version
      })
    )
    
    ;; Update metadata notes
    (match (map-get? record-metadata { record-id: record-id })
      metadata
        (map-set record-metadata
          { record-id: record-id }
          (merge metadata { notes: notes, size: (len encrypted-data) })
        )
      true
    )
    
    ;; Log the update
    (map-set audit-log
      { record-id: record-id, timestamp: current-height }
      { action: "updated", actor: tx-sender, details: "record modified" }
    )
    
    (ok new-version)
  )
)

;; Deactivate a record (soft delete)
(define-public (deactivate-record (record-id uint))
  (let
    (
      (record (unwrap! (map-get? health-records { record-id: record-id }) err-record-not-found))
    )
    (asserts! (is-eq tx-sender (get patient record)) err-not-authorized)
    (asserts! (get is-active record) err-invalid-record)
    
    (map-set health-records
      { record-id: record-id }
      (merge record { is-active: false, updated-at: stacks-block-height })
    )
    
    (map-set audit-log
      { record-id: record-id, timestamp: stacks-block-height }
      { action: "deactivated", actor: tx-sender, details: "record archived" }
    )
    
    (ok true)
  )
)

;; Reactivate a deactivated record
(define-public (reactivate-record (record-id uint))
  (let
    (
      (record (unwrap! (map-get? health-records { record-id: record-id }) err-record-not-found))
    )
    (asserts! (is-eq tx-sender (get patient record)) err-not-authorized)
    (asserts! (not (get is-active record)) err-invalid-record)
    
    (map-set health-records
      { record-id: record-id }
      (merge record { is-active: true, updated-at: stacks-block-height })
    )
    
    (ok true)
  )
)

;; Read-only Functions

;; Get record details
(define-read-only (get-record (record-id uint))
  (ok (map-get? health-records { record-id: record-id }))
)

;; Get record metadata
(define-read-only (get-record-metadata (record-id uint))
  (ok (map-get? record-metadata { record-id: record-id }))
)

;; Get specific version of a record
(define-read-only (get-record-version (record-id uint) (version uint))
  (ok (map-get? record-versions { record-id: record-id, version: version }))
)

;; Get all record IDs for a patient
(define-read-only (get-patient-records (patient principal))
  (ok (map-get? patient-records { patient: patient }))
)

;; Check if caller is record owner
(define-read-only (is-record-owner (record-id uint) (caller principal))
  (match (map-get? health-records { record-id: record-id })
    record (ok (is-eq caller (get patient record)))
    (ok false)
  )
)

;; Get total number of records
(define-read-only (get-total-records)
  (ok (var-get record-counter))
)

;; Get total number of patients
(define-read-only (get-total-patients)
  (ok (var-get total-patients))
)

;; Get audit log entry
(define-read-only (get-audit-log (record-id uint) (timestamp uint))
  (ok (map-get? audit-log { record-id: record-id, timestamp: timestamp }))
)

