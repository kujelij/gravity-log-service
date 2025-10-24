;; gravity-log-service

;; Error code definitions
(define-constant ERR_ENTITY_NOT_LOCATED (err u401))
(define-constant ERR_ENTITY_DUPLICATION (err u402))
(define-constant ERR_LABEL_INVALID (err u403))
(define-constant ERR_METRICS_INVALID (err u404))
(define-constant ERR_PERMISSION_DENIED (err u405))
(define-constant ERR_SOURCE_INVALID (err u406))
(define-constant ERR_ACTION_BLOCKED (err u407))
(define-constant ERR_ENTRY_FORBIDDEN (err u408))
(define-constant ERR_TOKEN_INVALID (err u409))
(define-constant ERR_ADDRESS_INVALID (err u410))
(define-constant ERR_WATCH_EXISTS (err u411))
(define-constant ERR_WATCH_MISSING (err u412))


;; Public function for advanced security check
(define-public (perform-security-check (id uint) (code uint) (operation (string-ascii 32)))
  (let
    (
      (entry-data (unwrap! (map-get? registry-entries { entity-id: id }) ERR_ENTITY_NOT_LOCATED))
      (perm-data (unwrap! (map-get? permission-registry { entity-id: id, granted-to: tx-sender }) ERR_ENTRY_FORBIDDEN))
      (hash-result (+ id block-height (get metric-value entry-data)))
    )
    (asserts! (entity-exists-check id) ERR_ENTITY_NOT_LOCATED)
    (asserts! (permission-check id tx-sender) ERR_ENTRY_FORBIDDEN)
    (asserts! (> (len operation) u0) ERR_LABEL_INVALID)
    (asserts! (< (len operation) u33) ERR_LABEL_INVALID)
    (asserts! (> code u0) ERR_TOKEN_INVALID)

    (asserts! (is-eq (mod hash-result u1000) (mod code u1000)) ERR_TOKEN_INVALID)

    (map-set permission-registry
      { entity-id: id, granted-to: tx-sender }
      (merge perm-data { grant-height: block-height })
    )

    (ok hash-result)
  )
)

;; Public function to create audit record
(define-public (log-audit-record (id uint) (category (string-ascii 32)) (detail (string-ascii 96)))
  (let
    (
      (entry-data (unwrap! (map-get? registry-entries { entity-id: id }) ERR_ENTITY_NOT_LOCATED))
    )
    (asserts! (entity-exists-check id) ERR_ENTITY_NOT_LOCATED)
    (asserts! (permission-check id tx-sender) ERR_ENTRY_FORBIDDEN)
    (asserts! (> (len category) u0) ERR_LABEL_INVALID)
    (asserts! (< (len category) u33) ERR_LABEL_INVALID)
    (asserts! (> (len detail) u0) ERR_LABEL_INVALID)
    (asserts! (< (len detail) u97) ERR_LABEL_INVALID)

    (map-set permission-registry
      { entity-id: id, granted-to: tx-sender }
      { 
        is-permitted: true,
        granted-by: tx-sender,
        grant-height: block-height
      }
    )

    (ok block-height)
  )
)

;; Public function to validate data integrity
(define-public (check-data-integrity (id uint))
  (let
    (
      (entry-data (unwrap! (map-get? registry-entries { entity-id: id }) ERR_ENTITY_NOT_LOCATED))
      (owner-perm (map-get? permission-registry { entity-id: id, granted-to: (get owner-address entry-data) }))
    )
    (asserts! (entity-exists-check id) ERR_ENTITY_NOT_LOCATED)
    (asserts! (verify-ownership id tx-sender) ERR_PERMISSION_DENIED)

    (asserts! (is-some owner-perm) ERR_ENTRY_FORBIDDEN)
    (asserts! (and (> (len (get label-text entry-data)) u0) (< (len (get label-text entry-data)) u65)) ERR_LABEL_INVALID)
    (asserts! (and (> (get metric-value entry-data) u0) (< (get metric-value entry-data) u1000000000)) ERR_METRICS_INVALID)
    (asserts! (and (> (len (get source-location entry-data)) u0) (< (len (get source-location entry-data)) u33)) ERR_SOURCE_INVALID)
    (asserts! (and (> (len (get description-text entry-data)) u0) (< (len (get description-text entry-data)) u129)) ERR_LABEL_INVALID)
    (asserts! (check-category-list (get category-list entry-data)) ERR_LABEL_INVALID)

    (ok true)
  )
)

;; Public function for emergency ownership override
(define-public (execute-emergency-override (id uint) (recipient principal) (justification (string-ascii 64)))
  (let
    (
      (entry-data (unwrap! (map-get? registry-entries { entity-id: id }) ERR_ENTITY_NOT_LOCATED))
    )
    (asserts! (is-eq tx-sender PROTOCOL_OWNER) ERR_PERMISSION_DENIED)
    (asserts! (entity-exists-check id) ERR_ENTITY_NOT_LOCATED)
    (asserts! (address-validity-check recipient) ERR_ADDRESS_INVALID)
    (asserts! (> (len justification) u0) ERR_LABEL_INVALID)
    (asserts! (< (len justification) u65) ERR_LABEL_INVALID)
    (asserts! (not (is-eq recipient (get owner-address entry-data))) ERR_TOKEN_INVALID)

    (map-set registry-entries
      { entity-id: id }
      (merge entry-data { owner-address: recipient })
    )

    (map-set permission-registry
      { entity-id: id, granted-to: recipient }
      {
        is-permitted: true,
        granted-by: PROTOCOL_OWNER,
        grant-height: block-height
      }
    )
    (ok true)
  )
)

;; System authority designation
(define-constant PROTOCOL_OWNER tx-sender)

;; Global counter for entity tracking
(define-data-var entity-sequence-number uint u0)

;; Core entity storage structure
(define-map registry-entries
  { entity-id: uint }
  {
    label-text: (string-ascii 64),
    owner-address: principal,
    metric-value: uint,
    creation-height: uint,
    source-location: (string-ascii 32),
    description-text: (string-ascii 128),
    category-list: (list 10 (string-ascii 32))
  }
)

;; Permission management structure
(define-map permission-registry
  { entity-id: uint, granted-to: principal }
  { 
    is-permitted: bool,
    granted-by: principal,
    grant-height: uint
  }
)

;; Monitoring list structure
(define-map monitoring-records
  { monitor-address: principal, entity-id: uint }
  {
    watch-start: uint,
    watch-update: uint
  }
)

;; Validation helper for category tags
(define-private (check-single-category (tag (string-ascii 32)))
  (and 
    (> (len tag) u0)
    (< (len tag) u33)
  )
)

;; Validation helper for full category list
(define-private (check-category-list (tags (list 10 (string-ascii 32))))
  (and
    (> (len tags) u0)
    (<= (len tags) u10)
    (is-eq (len (filter check-single-category tags)) (len tags))
  )
)

;; Check if entity exists in registry
(define-private (entity-exists-check (id uint))
  (is-some (map-get? registry-entries { entity-id: id }))
)

;; Verify ownership of entity
(define-private (verify-ownership (id uint) (addr principal))
  (match (map-get? registry-entries { entity-id: id })
    entry-data (is-eq (get owner-address entry-data) addr)
    false
  )
)

;; Verify valid principal address
(define-private (address-validity-check (addr principal))
  (not (is-eq addr 'ST000000000000000000002AMW42H))
)

;; Check permission status
(define-private (permission-check (id uint) (addr principal))
  (match (map-get? permission-registry { entity-id: id, granted-to: addr })
    perm-data (get is-permitted perm-data)
    false
  )
)

;; Check monitoring status
(define-private (monitoring-status-check (id uint) (addr principal))
  (is-some (map-get? monitoring-records { monitor-address: addr, entity-id: id }))
)

;; Retrieve metric value
(define-private (get-metric-value (id uint))
  (default-to u0 
    (get metric-value 
      (map-get? registry-entries { entity-id: id })
    )
  )
)

;; Public function to register new entity
(define-public (create-registry-entry (label (string-ascii 64)) (metric uint) (source (string-ascii 32)) 
                                       (desc (string-ascii 128)) (cats (list 10 (string-ascii 32))))
  (let
    (
      (next-id (+ (var-get entity-sequence-number) u1))
    )
    (asserts! (> (len label) u0) ERR_LABEL_INVALID)
    (asserts! (< (len label) u65) ERR_LABEL_INVALID)
    (asserts! (> metric u0) ERR_METRICS_INVALID)
    (asserts! (< metric u1000000000) ERR_METRICS_INVALID)
    (asserts! (> (len source) u0) ERR_SOURCE_INVALID)
    (asserts! (< (len source) u33) ERR_SOURCE_INVALID)
    (asserts! (> (len desc) u0) ERR_LABEL_INVALID)
    (asserts! (< (len desc) u129) ERR_LABEL_INVALID)
    (asserts! (check-category-list cats) ERR_LABEL_INVALID)

    (map-insert registry-entries
      { entity-id: next-id }
      {
        label-text: label,
        owner-address: tx-sender,
        metric-value: metric,
        creation-height: block-height,
        source-location: source,
        description-text: desc,
        category-list: cats
      }
    )

    (map-insert permission-registry
      { entity-id: next-id, granted-to: tx-sender }
      { 
        is-permitted: true,
        granted-by: tx-sender,
        grant-height: block-height
      }
    )
    (var-set entity-sequence-number next-id)
    (ok next-id)
  )
)

;; Public function to modify entity data
(define-public (update-entry-details (id uint) (new-label (string-ascii 64)) (new-metric uint) 
                                      (new-source (string-ascii 32)) (new-desc (string-ascii 128)) 
                                      (new-cats (list 10 (string-ascii 32))))
  (let
    (
      (entry-data (unwrap! (map-get? registry-entries { entity-id: id }) ERR_ENTITY_NOT_LOCATED))
    )
    (asserts! (entity-exists-check id) ERR_ENTITY_NOT_LOCATED)
    (asserts! (is-eq (get owner-address entry-data) tx-sender) ERR_PERMISSION_DENIED)
    (asserts! (> (len new-label) u0) ERR_LABEL_INVALID)
    (asserts! (< (len new-label) u65) ERR_LABEL_INVALID)
    (asserts! (> new-metric u0) ERR_METRICS_INVALID)
    (asserts! (< new-metric u1000000000) ERR_METRICS_INVALID)
    (asserts! (> (len new-source) u0) ERR_SOURCE_INVALID)
    (asserts! (< (len new-source) u33) ERR_SOURCE_INVALID)
    (asserts! (> (len new-desc) u0) ERR_LABEL_INVALID)
    (asserts! (< (len new-desc) u129) ERR_LABEL_INVALID)
    (asserts! (check-category-list new-cats) ERR_LABEL_INVALID)

    (map-set registry-entries
      { entity-id: id }
      (merge entry-data { 
        label-text: new-label, 
        metric-value: new-metric, 
        source-location: new-source, 
        description-text: new-desc, 
        category-list: new-cats 
      })
    )
    (ok true)
  )
)

;; Public function to transfer ownership
(define-public (reassign-ownership (id uint) (recipient principal))
  (let
    (
      (entry-data (unwrap! (map-get? registry-entries { entity-id: id }) ERR_ENTITY_NOT_LOCATED))
    )
    (asserts! (entity-exists-check id) ERR_ENTITY_NOT_LOCATED)
    (asserts! (verify-ownership id tx-sender) ERR_PERMISSION_DENIED)
    (asserts! (not (is-eq recipient tx-sender)) ERR_TOKEN_INVALID)
    (asserts! (address-validity-check recipient) ERR_ADDRESS_INVALID)

    (map-set registry-entries
      { entity-id: id }
      (merge entry-data { owner-address: recipient })
    )

    (map-set permission-registry
      { entity-id: id, granted-to: recipient }
      {
        is-permitted: true,
        granted-by: tx-sender,
        grant-height: block-height
      }
    )
    (ok true)
  )
)

;; Public function to remove access rights
(define-public (remove-access-rights (id uint) (target principal))
  (let
    (
      (entry-data (unwrap! (map-get? registry-entries { entity-id: id }) ERR_ENTITY_NOT_LOCATED))
      (perm-data (unwrap! (map-get? permission-registry { entity-id: id, granted-to: target }) ERR_PERMISSION_DENIED))
    )
    (asserts! (entity-exists-check id) ERR_ENTITY_NOT_LOCATED)
    (asserts! (verify-ownership id tx-sender) ERR_PERMISSION_DENIED)
    (asserts! (not (is-eq target tx-sender)) ERR_TOKEN_INVALID)

    (map-delete permission-registry { entity-id: id, granted-to: target })
    (if (monitoring-status-check id target)
      (map-delete monitoring-records { monitor-address: target, entity-id: id })
      true
    )
    (ok true)
  )
)


