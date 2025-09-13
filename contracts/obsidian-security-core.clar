;; ObsidianSecurityCore Protocol Implementation
;; Advanced cryptographic asset management system with hierarchical access control
;; Implements secure data containerization with temporal permission boundaries


;; System Error Response Codes
(define-constant ERR_PERMISSION_DENIED (err u100))
(define-constant ERR_INVALID_DATA_STRUCTURE (err u101))
(define-constant ERR_CONTAINER_NOT_FOUND (err u102))
(define-constant ERR_CONTAINER_ALREADY_EXISTS (err u103))
(define-constant ERR_METADATA_VALIDATION_FAILED (err u104))
(define-constant ERR_INSUFFICIENT_PRIVILEGES (err u105))
(define-constant ERR_TIME_BOUNDARY_EXCEEDED (err u106))
(define-constant ERR_INVALID_ACCESS_LEVEL (err u107))
(define-constant ERR_CATEGORY_FORMAT_ERROR (err u108))
(define-constant SYSTEM_ADMIN tx-sender)


;; Access Level Type Definitions
(define-constant ACCESS_LEVEL_VIEWER "read")
(define-constant ACCESS_LEVEL_EDITOR "write") 
(define-constant ACCESS_LEVEL_OWNER "admin")

;; System State Tracking
(define-data-var registry-sequence-counter uint u0)

;; Core Registry Storage Maps
(define-map secure-asset-containers
    { container-registry-id: uint }
    {
        asset-identifier: (string-ascii 50),
        container-owner: principal,
        security-hash-signature: (string-ascii 64),
        metadata-description: (string-ascii 200),
        creation-block-height: uint,
        last-modified-block-height: uint,
        category-classification: (string-ascii 20),
        property-tags: (list 5 (string-ascii 30))
    }
)

;; Permission Matrix Storage
(define-map access-permission-grants
    { container-registry-id: uint, authorized-principal: principal }
    {
        permission-level: (string-ascii 10),
        grant-start-block: uint,
        grant-expiry-block: uint,
        can-modify-structure: bool
    }
)

;; Alternative Storage Matrix for Enhanced Query Performance
(define-map indexed-secure-containers
    { container-registry-id: uint }
    {
        asset-identifier: (string-ascii 50),
        container-owner: principal,
        security-hash-signature: (string-ascii 64),
        metadata-description: (string-ascii 200),
        creation-block-height: uint,
        last-modified-block-height: uint,
        category-classification: (string-ascii 20),
        property-tags: (list 5 (string-ascii 30))
    }
)

;; Input Validation Functions
(define-private (verify-asset-identifier-format (identifier (string-ascii 50)))
    (and
        (> (len identifier) u0)
        (<= (len identifier) u50)
    )
)

(define-private (verify-security-hash-format (hash-signature (string-ascii 64)))
    (and
        (is-eq (len hash-signature) u64)
        (> (len hash-signature) u0)
    )
)

(define-private (verify-property-tags-structure (tags (list 5 (string-ascii 30))))
    (and
        (>= (len tags) u1)
        (<= (len tags) u5)
        (is-eq (len (filter verify-single-property-tag tags)) (len tags))
    )
)

(define-private (verify-single-property-tag (tag (string-ascii 30)))
    (and
        (> (len tag) u0)
        (<= (len tag) u30)
    )
)

(define-private (verify-metadata-description-format (description (string-ascii 200)))
    (and
        (>= (len description) u1)
        (<= (len description) u200)
    )
)

(define-private (verify-category-classification-format (classification (string-ascii 20)))
    (and
        (>= (len classification) u1)
        (<= (len classification) u20)
    )
)

(define-private (verify-permission-level-validity (access-level (string-ascii 10)))
    (or
        (is-eq access-level ACCESS_LEVEL_VIEWER)
        (is-eq access-level ACCESS_LEVEL_EDITOR)
        (is-eq access-level ACCESS_LEVEL_OWNER)
    )
)

(define-private (verify-time-duration-bounds (duration uint))
    (and
        (> duration u0)
        (<= duration u52560) ;; Maximum one year in blocks
    )
)

(define-private (verify-authorized-principal-validity (principal-address principal))
    (not (is-eq principal-address tx-sender))
)

(define-private (check-container-ownership-rights (container-id uint) (requesting-principal principal))
    (match (map-get? secure-asset-containers { container-registry-id: container-id })
        container-data (is-eq (get container-owner container-data) requesting-principal)
        false
    )
)

(define-private (check-container-existence-status (container-id uint))
    (is-some (map-get? secure-asset-containers { container-registry-id: container-id }))
)

(define-private (verify-modification-capability-flag (can-modify bool))
    (or (is-eq can-modify true) (is-eq can-modify false))
)

;; Advanced Security Validation Functions
(define-private (validate-container-hash-integrity 
    (container-id uint) 
    (provided-hash (string-ascii 64))
)
    (match (map-get? secure-asset-containers { container-registry-id: container-id })
        container-data (is-eq (get security-hash-signature container-data) provided-hash)
        false
    )
)

(define-private (validate-active-permission-status
    (container-id uint)
    (principal-address principal)
)
    (match (map-get? access-permission-grants { container-registry-id: container-id, authorized-principal: principal-address })
        permission-data (< block-height (get grant-expiry-block permission-data))
        false
    )
)

;; Primary Container Management Operations
(define-public (initialize-secure-container 
    (asset-identifier (string-ascii 50))
    (security-hash-signature (string-ascii 64))
    (metadata-description (string-ascii 200))
    (category-classification (string-ascii 20))
    (property-tags (list 5 (string-ascii 30)))
)
    (let
        (
            (next-container-id (+ (var-get registry-sequence-counter) u1))
            (current-block-time block-height)
        )
        ;; Comprehensive input validation sequence
        (asserts! (verify-asset-identifier-format asset-identifier) ERR_INVALID_DATA_STRUCTURE)
        (asserts! (verify-security-hash-format security-hash-signature) ERR_INVALID_DATA_STRUCTURE)
        (asserts! (verify-metadata-description-format metadata-description) ERR_METADATA_VALIDATION_FAILED)
        (asserts! (verify-category-classification-format category-classification) ERR_CATEGORY_FORMAT_ERROR)
        (asserts! (verify-property-tags-structure property-tags) ERR_METADATA_VALIDATION_FAILED)

        ;; Store container data in primary registry
        (map-set secure-asset-containers
            { container-registry-id: next-container-id }
            {
                asset-identifier: asset-identifier,
                container-owner: tx-sender,
                security-hash-signature: security-hash-signature,
                metadata-description: metadata-description,
                creation-block-height: current-block-time,
                last-modified-block-height: current-block-time,
                category-classification: category-classification,
                property-tags: property-tags
            }
        )

        ;; Update global sequence counter
        (var-set registry-sequence-counter next-container-id)
        (ok next-container-id)
    )
)

(define-public (modify-container-properties
    (container-registry-id uint)
    (updated-asset-identifier (string-ascii 50))
    (updated-security-hash (string-ascii 64))
    (updated-metadata-description (string-ascii 200))
    (updated-property-tags (list 5 (string-ascii 30)))
)
    (let
        (
            (existing-container (unwrap! (map-get? secure-asset-containers { container-registry-id: container-registry-id }) ERR_CONTAINER_NOT_FOUND))
        )
        ;; Verify ownership permissions
        (asserts! (check-container-ownership-rights container-registry-id tx-sender) ERR_PERMISSION_DENIED)

        ;; Validate updated data structures
        (asserts! (verify-asset-identifier-format updated-asset-identifier) ERR_INVALID_DATA_STRUCTURE)
        (asserts! (verify-security-hash-format updated-security-hash) ERR_INVALID_DATA_STRUCTURE)
        (asserts! (verify-metadata-description-format updated-metadata-description) ERR_METADATA_VALIDATION_FAILED)
        (asserts! (verify-property-tags-structure updated-property-tags) ERR_METADATA_VALIDATION_FAILED)

        ;; Apply container modifications
        (map-set secure-asset-containers
            { container-registry-id: container-registry-id }
            (merge existing-container {
                asset-identifier: updated-asset-identifier,
                security-hash-signature: updated-security-hash,
                metadata-description: updated-metadata-description,
                last-modified-block-height: block-height,
                property-tags: updated-property-tags
            })
        )
        (ok true)
    )
)

(define-public (establish-access-permission
    (container-registry-id uint)
    (authorized-principal principal)
    (permission-level (string-ascii 10))
    (access-duration uint)
    (can-modify-structure bool)
)
    (let
        (
            (current-block-time block-height)
            (permission-expiry-block (+ current-block-time access-duration))
        )
        ;; Validate request parameters
        (asserts! (check-container-existence-status container-registry-id) ERR_CONTAINER_NOT_FOUND)
        (asserts! (check-container-ownership-rights container-registry-id tx-sender) ERR_PERMISSION_DENIED)
        (asserts! (verify-authorized-principal-validity authorized-principal) ERR_INVALID_DATA_STRUCTURE)
        (asserts! (verify-permission-level-validity permission-level) ERR_INVALID_ACCESS_LEVEL)
        (asserts! (verify-time-duration-bounds access-duration) ERR_TIME_BOUNDARY_EXCEEDED)
        (asserts! (verify-modification-capability-flag can-modify-structure) ERR_INVALID_DATA_STRUCTURE)

        ;; Grant access permissions
        (map-set access-permission-grants
            { container-registry-id: container-registry-id, authorized-principal: authorized-principal }
            {
                permission-level: permission-level,
                grant-start-block: current-block-time,
                grant-expiry-block: permission-expiry-block,
                can-modify-structure: can-modify-structure
            }
        )
        (ok true)
    )
)

;; Enhanced Container Management Operations
(define-public (perform-optimized-container-update
    (container-registry-id uint)
    (updated-asset-identifier (string-ascii 50))
    (updated-security-hash (string-ascii 64))
    (updated-metadata-description (string-ascii 200))
    (updated-property-tags (list 5 (string-ascii 30)))
)
    (let
        (
            (existing-container (unwrap! (map-get? secure-asset-containers { container-registry-id: container-registry-id }) ERR_CONTAINER_NOT_FOUND))
        )
        ;; Verify ownership authorization
        (asserts! (check-container-ownership-rights container-registry-id tx-sender) ERR_PERMISSION_DENIED)

        ;; Compose updated container structure
        (let
            (
                (modified-container (merge existing-container {
                    asset-identifier: updated-asset-identifier,
                    security-hash-signature: updated-security-hash,
                    metadata-description: updated-metadata-description,
                    property-tags: updated-property-tags
                }))
            )
            ;; Apply container transformation
            (map-set secure-asset-containers { container-registry-id: container-registry-id } modified-container)
            (ok true)
        )
    )
)

(define-public (execute-secure-container-reconfiguration
    (container-registry-id uint)
    (updated-asset-identifier (string-ascii 50))
    (updated-security-hash (string-ascii 64))
    (updated-metadata-description (string-ascii 200))
    (updated-property-tags (list 5 (string-ascii 30)))
)
    (let
        (
            (existing-container (unwrap! (map-get? secure-asset-containers { container-registry-id: container-registry-id }) ERR_CONTAINER_NOT_FOUND))
            (current-container-owner (get container-owner existing-container))
        )
        ;; Multi-layer security verification
        (asserts! (is-eq current-container-owner tx-sender) ERR_PERMISSION_DENIED)
        (asserts! (check-container-ownership-rights container-registry-id tx-sender) ERR_PERMISSION_DENIED)

        ;; Comprehensive data structure validation
        (asserts! (verify-asset-identifier-format updated-asset-identifier) ERR_INVALID_DATA_STRUCTURE)
        (asserts! (verify-security-hash-format updated-security-hash) ERR_INVALID_DATA_STRUCTURE)
        (asserts! (verify-metadata-description-format updated-metadata-description) ERR_METADATA_VALIDATION_FAILED)
        (asserts! (verify-property-tags-structure updated-property-tags) ERR_METADATA_VALIDATION_FAILED)

        ;; Execute secure container transformation with temporal update
        (map-set secure-asset-containers
            { container-registry-id: container-registry-id }
            (merge existing-container {
                asset-identifier: updated-asset-identifier,
                security-hash-signature: updated-security-hash,
                metadata-description: updated-metadata-description,
                last-modified-block-height: block-height,
                property-tags: updated-property-tags
            })
        )
        (ok true)
    )
)

(define-public (create-enhanced-secure-container
    (asset-identifier (string-ascii 50))
    (security-hash-signature (string-ascii 64))
    (metadata-description (string-ascii 200))
    (category-classification (string-ascii 20))
    (property-tags (list 5 (string-ascii 30)))
)
    (let
        (
            (next-container-id (+ (var-get registry-sequence-counter) u1))
            (current-block-time block-height)
            (container-owner-principal tx-sender)
        )
        ;; Sequential validation for data integrity
        (asserts! (verify-asset-identifier-format asset-identifier) ERR_INVALID_DATA_STRUCTURE)
        (asserts! (verify-security-hash-format security-hash-signature) ERR_INVALID_DATA_STRUCTURE)
        (asserts! (verify-metadata-description-format metadata-description) ERR_METADATA_VALIDATION_FAILED)
        (asserts! (verify-category-classification-format category-classification) ERR_CATEGORY_FORMAT_ERROR)
        (asserts! (verify-property-tags-structure property-tags) ERR_METADATA_VALIDATION_FAILED)

        ;; Store in parallel indexed registry for optimized queries
        (map-set indexed-secure-containers
            { container-registry-id: next-container-id }
            {
                asset-identifier: asset-identifier,
                container-owner: container-owner-principal,
                security-hash-signature: security-hash-signature,
                metadata-description: metadata-description,
                creation-block-height: current-block-time,
                last-modified-block-height: current-block-time,
                category-classification: category-classification,
                property-tags: property-tags
            }
        )

        ;; Increment sequence counter and return container identifier
        (var-set registry-sequence-counter next-container-id)
        (ok next-container-id)
    )
)

(define-public (configure-enhanced-access-bridge
    (container-registry-id uint)
    (authorized-principal principal)
    (permission-level (string-ascii 10))
    (access-duration uint)
    (can-modify-structure bool)
)
    (let
        (
            (current-block-time block-height)
            (permission-expiry-block (+ current-block-time access-duration))
            (container-exists (check-container-existence-status container-registry-id))
        )
        ;; Comprehensive validation sequence
        (asserts! container-exists ERR_CONTAINER_NOT_FOUND)
        (asserts! (check-container-ownership-rights container-registry-id tx-sender) ERR_PERMISSION_DENIED)
        (asserts! (verify-authorized-principal-validity authorized-principal) ERR_INVALID_DATA_STRUCTURE)
        (asserts! (verify-permission-level-validity permission-level) ERR_INVALID_ACCESS_LEVEL)
        (asserts! (verify-time-duration-bounds access-duration) ERR_TIME_BOUNDARY_EXCEEDED)
        (asserts! (verify-modification-capability-flag can-modify-structure) ERR_INVALID_DATA_STRUCTURE)

        ;; Establish multi-dimensional access bridge
        (map-set access-permission-grants
            { container-registry-id: container-registry-id, authorized-principal: authorized-principal }
            {
                permission-level: permission-level,
                grant-start-block: current-block-time,
                grant-expiry-block: permission-expiry-block,
                can-modify-structure: can-modify-structure
            }
        )
        (ok true)
    )
)

