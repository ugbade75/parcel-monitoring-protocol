;; parcel-monitor-infrastructure

;; Error code definitions for transaction failures
(define-constant ERR_ITEM_MISSING (err u401))
(define-constant ERR_DUPLICATE_ENTRY (err u402))
(define-constant ERR_LABEL_INVALID (err u403))
(define-constant ERR_MASS_INVALID (err u404))
(define-constant ERR_UNAUTHORIZED_ACTION (err u405))
(define-constant ERR_COORDS_INVALID (err u406))
(define-constant ERR_UNAVAILABLE_RESOURCE (err u407))
(define-constant ERR_FORBIDDEN_ACCESS (err u408))
(define-constant ERR_VERIFICATION_FAIL (err u409))
(define-constant ERR_PRINCIPAL_INVALID (err u410))
(define-constant ERR_DUPLICATE_MONITOR (err u411))
(define-constant ERR_MONITOR_ABSENT (err u412))

;; Administrative authority principal
(define-constant SYSTEM_ADMINISTRATOR tx-sender)

;; Global counter for registry entries
(define-data-var registry-entry-counter uint u0)

;; Core storage map for vault items
(define-map vault-inventory
  { item-identifier: uint }
  {
    label-text: (string-ascii 64),
    owner-principal: principal,
    mass-value: uint,
    timestamp-created: uint,
    coordinates-info: (string-ascii 32),
    metadata-text: (string-ascii 128),
    category-tags: (list 10 (string-ascii 32))
  }
)

;; Permission management map
(define-map permission-ledger
  { item-identifier: uint, authorized-principal: principal }
  { 
    permission-active: bool,
    authorized-by: principal,
    authorization-timestamp: uint
  }
)

;; User monitoring map
(define-map observer-registry
  { observer-principal: principal, item-identifier: uint }
  {
    registration-timestamp: uint,
    last-update-timestamp: uint
  }
)


;; Permission revocation function
(define-public (deauthorize-principal (item-id uint) (target-principal principal))
  (let
    (
      (inventory-entry (unwrap! (map-get? vault-inventory { item-identifier: item-id }) ERR_ITEM_MISSING))
      (permission-entry (unwrap! (map-get? permission-ledger { item-identifier: item-id, authorized-principal: target-principal }) ERR_UNAUTHORIZED_ACTION))
    )
    (asserts! (item-exists-check item-id) ERR_ITEM_MISSING)
    (asserts! (ownership-verification item-id tx-sender) ERR_UNAUTHORIZED_ACTION)
    (asserts! (not (is-eq target-principal tx-sender)) ERR_VERIFICATION_FAIL)

    (map-delete permission-ledger { item-identifier: item-id, authorized-principal: target-principal })

    (if (observer-status-check item-id target-principal)
      (map-delete observer-registry { observer-principal: target-principal, item-identifier: item-id })
      true
    )
    (ok true)
  )
)

;; Mass permission reset function
(define-public (reset-all-permissions (item-id uint))
  (let
    (
      (inventory-entry (unwrap! (map-get? vault-inventory { item-identifier: item-id }) ERR_ITEM_MISSING))
    )
    (asserts! (item-exists-check item-id) ERR_ITEM_MISSING)
    (asserts! (ownership-verification item-id tx-sender) ERR_UNAUTHORIZED_ACTION)

    (map-set permission-ledger
      { item-identifier: item-id, authorized-principal: tx-sender }
      { 
        permission-active: true,
        authorized-by: tx-sender,
        authorization-timestamp: block-height
      }
    )
    (ok true)
  )
)

;; Observer registry addition function
(define-public (register-as-observer (item-id uint))
  (let
    (
      (inventory-entry (unwrap! (map-get? vault-inventory { item-identifier: item-id }) ERR_ITEM_MISSING))
    )
    (asserts! (item-exists-check item-id) ERR_ITEM_MISSING)
    (asserts! (permission-status-check item-id tx-sender) ERR_FORBIDDEN_ACCESS)
    (asserts! (not (observer-status-check item-id tx-sender)) ERR_DUPLICATE_MONITOR)

    (map-insert observer-registry
      { observer-principal: tx-sender, item-identifier: item-id }
      {
        registration-timestamp: block-height,
        last-update-timestamp: block-height
      }
    )
    (ok true)
  )
)

;; Observer registry removal function
(define-public (unregister-as-observer (item-id uint))
  (let
    (
      (inventory-entry (unwrap! (map-get? vault-inventory { item-identifier: item-id }) ERR_ITEM_MISSING))
    )
    (asserts! (item-exists-check item-id) ERR_ITEM_MISSING)
    (asserts! (observer-status-check item-id tx-sender) ERR_MONITOR_ABSENT)

    (map-delete observer-registry { observer-principal: tx-sender, item-identifier: item-id })
    (ok true)
  )
)

;; Authentication protocol execution function
(define-public (perform-authentication-protocol 
  (item-id uint) 
  (verification-value uint) 
  (operation-identifier (string-ascii 32)))
  (let
    (
      (inventory-entry (unwrap! (map-get? vault-inventory { item-identifier: item-id }) ERR_ITEM_MISSING))
      (permission-entry (unwrap! (map-get? permission-ledger { item-identifier: item-id, authorized-principal: tx-sender }) ERR_FORBIDDEN_ACCESS))
      (computed-hash (+ item-id block-height (get mass-value inventory-entry)))
    )
    (asserts! (item-exists-check item-id) ERR_ITEM_MISSING)
    (asserts! (permission-status-check item-id tx-sender) ERR_FORBIDDEN_ACCESS)
    (asserts! (and (> (len operation-identifier) u0) (< (len operation-identifier) u33)) ERR_LABEL_INVALID)
    (asserts! (> verification-value u0) ERR_VERIFICATION_FAIL)
    (asserts! (is-eq (mod computed-hash u1000) (mod verification-value u1000)) ERR_VERIFICATION_FAIL)

    (map-set permission-ledger
      { item-identifier: item-id, authorized-principal: tx-sender }
      (merge permission-entry { authorization-timestamp: block-height })
    )

    (ok computed-hash)
  )
)

;; Activity logging function
(define-public (log-activity-event 
  (item-id uint) 
  (event-category (string-ascii 32)) 
  (event-description (string-ascii 96)))
  (let
    (
      (inventory-entry (unwrap! (map-get? vault-inventory { item-identifier: item-id }) ERR_ITEM_MISSING))
    )
    (asserts! (item-exists-check item-id) ERR_ITEM_MISSING)
    (asserts! (permission-status-check item-id tx-sender) ERR_FORBIDDEN_ACCESS)
    (asserts! (and (> (len event-category) u0) (< (len event-category) u33)) ERR_LABEL_INVALID)
    (asserts! (and (> (len event-description) u0) (< (len event-description) u97)) ERR_LABEL_INVALID)

    (map-set permission-ledger
      { item-identifier: item-id, authorized-principal: tx-sender }
      { 
        permission-active: true,
        authorized-by: tx-sender,
        authorization-timestamp: block-height
      }
    )

    (ok block-height)
  )
)

;; Comprehensive integrity validation function
(define-public (verify-entry-integrity (item-id uint))
  (let
    (
      (inventory-entry (unwrap! (map-get? vault-inventory { item-identifier: item-id }) ERR_ITEM_MISSING))
      (owner-permission (map-get? permission-ledger { item-identifier: item-id, authorized-principal: (get owner-principal inventory-entry) }))
    )
    (asserts! (item-exists-check item-id) ERR_ITEM_MISSING)
    (asserts! (ownership-verification item-id tx-sender) ERR_UNAUTHORIZED_ACTION)
    (asserts! (is-some owner-permission) ERR_FORBIDDEN_ACCESS)
    (asserts! (and (> (len (get label-text inventory-entry)) u0) (< (len (get label-text inventory-entry)) u65)) ERR_LABEL_INVALID)
    (asserts! (and (> (get mass-value inventory-entry) u0) (< (get mass-value inventory-entry) u1000000000)) ERR_MASS_INVALID)
    (asserts! (and (> (len (get coordinates-info inventory-entry)) u0) (< (len (get coordinates-info inventory-entry)) u33)) ERR_COORDS_INVALID)
    (asserts! (and (> (len (get metadata-text inventory-entry)) u0) (< (len (get metadata-text inventory-entry)) u129)) ERR_LABEL_INVALID)
    (asserts! (tag-collection-validator (get category-tags inventory-entry)) ERR_LABEL_INVALID)

    (ok true)
  )
)

;; Validation helper for item existence
(define-private (item-exists-check (item-id uint))
  (is-some (map-get? vault-inventory { item-identifier: item-id }))
)

;; Ownership verification helper
(define-private (ownership-verification (item-id uint) (principal-check principal))
  (match (map-get? vault-inventory { item-identifier: item-id })
    inventory-entry (is-eq (get owner-principal inventory-entry) principal-check)
    false
  )
)

;; Principal address validation
(define-private (principal-validator (address principal))
  (not (is-eq address 'ST000000000000000000002AMW42H))
)

;; Permission status verification
(define-private (permission-status-check (item-id uint) (principal-check principal))
  (match (map-get? permission-ledger { item-identifier: item-id, authorized-principal: principal-check })
    permission-entry (get permission-active permission-entry)
    false
  )
)

;; Observer status verification
(define-private (observer-status-check (item-id uint) (principal-check principal))
  (is-some (map-get? observer-registry { observer-principal: principal-check, item-identifier: item-id }))
)

;; Mass value retrieval
(define-private (mass-value-fetch (item-id uint))
  (default-to u0 
    (get mass-value 
      (map-get? vault-inventory { item-identifier: item-id })
    )
  )
)

;; Single tag validation logic
(define-private (single-tag-validator (tag-value (string-ascii 32)))
  (and 
    (> (len tag-value) u0)
    (< (len tag-value) u33)
  )
)

;; Tag collection validation logic
(define-private (tag-collection-validator (tag-list (list 10 (string-ascii 32))))
  (and
    (> (len tag-list) u0)
    (<= (len tag-list) u10)
    (is-eq (len (filter single-tag-validator tag-list)) (len tag-list))
  )
)

;; Primary registration function for new vault items
(define-public (create-vault-entry 
  (label (string-ascii 64)) 
  (mass uint) 
  (coords (string-ascii 32)) 
  (metadata (string-ascii 128)) 
  (tags (list 10 (string-ascii 32))))
  (let
    (
      (new-item-id (+ (var-get registry-entry-counter) u1))
    )
    (asserts! (and (> (len label) u0) (< (len label) u65)) ERR_LABEL_INVALID)
    (asserts! (and (> mass u0) (< mass u1000000000)) ERR_MASS_INVALID)
    (asserts! (and (> (len coords) u0) (< (len coords) u33)) ERR_COORDS_INVALID)
    (asserts! (and (> (len metadata) u0) (< (len metadata) u129)) ERR_LABEL_INVALID)
    (asserts! (tag-collection-validator tags) ERR_LABEL_INVALID)

    (map-insert vault-inventory
      { item-identifier: new-item-id }
      {
        label-text: label,
        owner-principal: tx-sender,
        mass-value: mass,
        timestamp-created: block-height,
        coordinates-info: coords,
        metadata-text: metadata,
        category-tags: tags
      }
    )

    (map-insert permission-ledger
      { item-identifier: new-item-id, authorized-principal: tx-sender }
      { 
        permission-active: true,
        authorized-by: tx-sender,
        authorization-timestamp: block-height
      }
    )

    (var-set registry-entry-counter new-item-id)
    (ok new-item-id)
  )
)

;; Modification function for existing vault entries
(define-public (update-vault-entry 
  (item-id uint) 
  (updated-label (string-ascii 64)) 
  (updated-mass uint) 
  (updated-coords (string-ascii 32)) 
  (updated-metadata (string-ascii 128)) 
  (updated-tags (list 10 (string-ascii 32))))
  (let
    (
      (inventory-entry (unwrap! (map-get? vault-inventory { item-identifier: item-id }) ERR_ITEM_MISSING))
    )
    (asserts! (item-exists-check item-id) ERR_ITEM_MISSING)
    (asserts! (is-eq (get owner-principal inventory-entry) tx-sender) ERR_UNAUTHORIZED_ACTION)
    (asserts! (and (> (len updated-label) u0) (< (len updated-label) u65)) ERR_LABEL_INVALID)
    (asserts! (and (> updated-mass u0) (< updated-mass u1000000000)) ERR_MASS_INVALID)
    (asserts! (and (> (len updated-coords) u0) (< (len updated-coords) u33)) ERR_COORDS_INVALID)
    (asserts! (and (> (len updated-metadata) u0) (< (len updated-metadata) u129)) ERR_LABEL_INVALID)
    (asserts! (tag-collection-validator updated-tags) ERR_LABEL_INVALID)

    (map-set vault-inventory
      { item-identifier: item-id }
      (merge inventory-entry { 
        label-text: updated-label, 
        mass-value: updated-mass, 
        coordinates-info: updated-coords, 
        metadata-text: updated-metadata, 
        category-tags: updated-tags 
      })
    )
    (ok true)
  )
)

;; Deletion function for vault entries
(define-public (delete-vault-entry (item-id uint))
  (let
    (
      (inventory-entry (unwrap! (map-get? vault-inventory { item-identifier: item-id }) ERR_ITEM_MISSING))
    )
    (asserts! (item-exists-check item-id) ERR_ITEM_MISSING)
    (asserts! (is-eq (get owner-principal inventory-entry) tx-sender) ERR_UNAUTHORIZED_ACTION)

    (map-delete vault-inventory { item-identifier: item-id })
    (ok true)
  )
)

;; Ownership transfer function for vault items
(define-public (execute-ownership-transfer (item-id uint) (recipient-principal principal))
  (let
    (
      (inventory-entry (unwrap! (map-get? vault-inventory { item-identifier: item-id }) ERR_ITEM_MISSING))
    )
    (asserts! (item-exists-check item-id) ERR_ITEM_MISSING)
    (asserts! (ownership-verification item-id tx-sender) ERR_UNAUTHORIZED_ACTION)
    (asserts! (not (is-eq recipient-principal tx-sender)) ERR_VERIFICATION_FAIL)
    (asserts! (principal-validator recipient-principal) ERR_PRINCIPAL_INVALID)

    (map-set vault-inventory
      { item-identifier: item-id }
      (merge inventory-entry { owner-principal: recipient-principal })
    )

    (map-set permission-ledger
      { item-identifier: item-id, authorized-principal: recipient-principal }
      {
        permission-active: true,
        authorized-by: tx-sender,
        authorization-timestamp: block-height
      }
    )
    (ok true)
  )
)

;; Administrative override for ownership transfer
(define-public (admin-forced-transfer 
  (item-id uint) 
  (new-owner-principal principal) 
  (justification (string-ascii 64)))
  (let
    (
      (inventory-entry (unwrap! (map-get? vault-inventory { item-identifier: item-id }) ERR_ITEM_MISSING))
    )
    (asserts! (is-eq tx-sender SYSTEM_ADMINISTRATOR) ERR_UNAUTHORIZED_ACTION)
    (asserts! (item-exists-check item-id) ERR_ITEM_MISSING)
    (asserts! (principal-validator new-owner-principal) ERR_PRINCIPAL_INVALID)
    (asserts! (and (> (len justification) u0) (< (len justification) u65)) ERR_LABEL_INVALID)
    (asserts! (not (is-eq new-owner-principal (get owner-principal inventory-entry))) ERR_VERIFICATION_FAIL)

    (map-set vault-inventory
      { item-identifier: item-id }
      (merge inventory-entry { owner-principal: new-owner-principal })
    )

    (map-set permission-ledger
      { item-identifier: item-id, authorized-principal: new-owner-principal }
      {
        permission-active: true,
        authorized-by: SYSTEM_ADMINISTRATOR,
        authorization-timestamp: block-height
      }
    )
    (ok true)
  )
)

;; Permission granting function
(define-public (authorize-principal (item-id uint) (target-principal principal))
  (let
    (
      (inventory-entry (unwrap! (map-get? vault-inventory { item-identifier: item-id }) ERR_ITEM_MISSING))
    )
    (asserts! (item-exists-check item-id) ERR_ITEM_MISSING)
    (asserts! (ownership-verification item-id tx-sender) ERR_UNAUTHORIZED_ACTION)
    (asserts! (not (is-eq target-principal tx-sender)) ERR_VERIFICATION_FAIL)

    (map-set permission-ledger
      { item-identifier: item-id, authorized-principal: target-principal }
      { 
        permission-active: true,
        authorized-by: tx-sender,
        authorization-timestamp: block-height
      }
    )
    (ok true)
  )
)



