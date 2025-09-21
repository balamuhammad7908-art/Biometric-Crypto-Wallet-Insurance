;; Crypto Theft Processor Contract
;; Automated compensation for cryptocurrency theft and security breaches

(define-constant ERR-UNAUTHORIZED (err u401))
(define-constant ERR-INVALID-INPUT (err u400))
(define-constant ERR-NOT-FOUND (err u404))
(define-constant ERR-ALREADY-EXISTS (err u409))
(define-constant ERR-INSUFFICIENT-FUNDS (err u402))
(define-constant ERR-INVALID-POLICY (err u412))

;; Claim status types
(define-constant CLAIM-STATUS-PENDING u1)
(define-constant CLAIM-STATUS-APPROVED u3)
(define-constant CLAIM-STATUS-REJECTED u4)
(define-constant CLAIM-STATUS-PAID u5)

;; Policy types
(define-constant POLICY-TYPE-BASIC u1)
(define-constant POLICY-TYPE-STANDARD u2)
(define-constant POLICY-TYPE-PREMIUM u3)

;; Incident types
(define-constant INCIDENT-UNAUTHORIZED-ACCESS u1)
(define-constant INCIDENT-BIOMETRIC-COMPROMISE u2)
(define-constant INCIDENT-DEVICE-THEFT u3)

;; Data Variables
(define-data-var next-claim-id uint u1)
(define-data-var next-policy-id uint u1)
(define-data-var contract-administrator principal tx-sender)
(define-data-var insurance-pool uint u0)

;; Insurance policies
(define-map insurance-policies
  { policy-id: uint }
  {
    holder: principal,
    policy-type: uint,
    coverage-amount: uint,
    premium-paid: uint,
    start-block: uint,
    end-block: uint,
    is-active: bool,
    deductible: uint
  }
)

;; User policy mappings
(define-map user-policies
  { user: principal }
  {
    active-policy-id: uint,
    total-premiums-paid: uint,
    total-claims-made: uint,
    last-claim-date: uint,
    risk-rating: uint
  }
)

;; Insurance claims
(define-map insurance-claims
  { claim-id: uint }
  {
    policy-id: uint,
    claimant: principal,
    incident-type: uint,
    claimed-amount: uint,
    incident-timestamp: uint,
    submission-timestamp: uint,
    status: uint,
    investigation-notes: (string-ascii 512),
    evidence-hash: (string-ascii 64),
    approved-amount: uint,
    payment-timestamp: uint
  }
)

;; Compensation records
(define-map compensations
  { claim-id: uint }
  {
    recipient: principal,
    amount: uint,
    payment-block: uint,
    transaction-hash: (string-ascii 64),
    compensation-type: (string-ascii 64)
  }
)

;; Policy configurations
(define-map policy-configurations
  { policy-type: uint }
  {
    max-coverage: uint,
    annual-premium-rate: uint,
    deductible-percentage: uint,
    claim-limit-per-year: uint,
    investigation-required: bool
  }
)

;; Initialize policy configurations
(define-private (initialize-policy-configurations)
  (begin
    ;; Basic policy
    (map-set policy-configurations
      { policy-type: POLICY-TYPE-BASIC }
      {
        max-coverage: u50000000,
        annual-premium-rate: u5,
        deductible-percentage: u10,
        claim-limit-per-year: u2,
        investigation-required: false
      }
    )
    ;; Standard policy
    (map-set policy-configurations
      { policy-type: POLICY-TYPE-STANDARD }
      {
        max-coverage: u200000000,
        annual-premium-rate: u4,
        deductible-percentage: u5,
        claim-limit-per-year: u3,
        investigation-required: true
      }
    )
    ;; Premium policy
    (map-set policy-configurations
      { policy-type: POLICY-TYPE-PREMIUM }
      {
        max-coverage: u500000000,
        annual-premium-rate: u3,
        deductible-percentage: u2,
        claim-limit-per-year: u5,
        investigation-required: true
      }
    )
  )
)

;; Purchase insurance policy
(define-public (purchase-policy (policy-type uint) (coverage-amount uint))
  (let (
    (user tx-sender)
    (policy-id (var-get next-policy-id))
    (config (unwrap! (map-get? policy-configurations { policy-type: policy-type }) ERR-INVALID-POLICY))
    (existing-user-policy (map-get? user-policies { user: user }))
  )
    ;; Validate policy type and coverage amount
    (asserts! (<= coverage-amount (get max-coverage config)) ERR-INVALID-INPUT)
    
    ;; Calculate premium
    (let (
      (annual-premium (/ (* coverage-amount (get annual-premium-rate config)) u100))
      (deductible (/ (* coverage-amount (get deductible-percentage config)) u100))
      (policy-duration u52560) ;; ~1 year in blocks
    )
      ;; Create policy
      (map-set insurance-policies
        { policy-id: policy-id }
        {
          holder: user,
          policy-type: policy-type,
          coverage-amount: coverage-amount,
          premium-paid: annual-premium,
          start-block: stacks-block-height,
          end-block: (+ stacks-block-height policy-duration),
          is-active: true,
          deductible: deductible
        }
      )
      
      ;; Update or create user policy record
      (match existing-user-policy
        user-policy
          (map-set user-policies
            { user: user }
            (merge user-policy {
              active-policy-id: policy-id,
              total-premiums-paid: (+ (get total-premiums-paid user-policy) annual-premium)
            })
          )
        (map-set user-policies
          { user: user }
          {
            active-policy-id: policy-id,
            total-premiums-paid: annual-premium,
            total-claims-made: u0,
            last-claim-date: u0,
            risk-rating: u1
          }
        )
      )
      
      ;; Add premium to insurance pool
      (var-set insurance-pool (+ (var-get insurance-pool) annual-premium))
      
      ;; Increment policy ID
      (var-set next-policy-id (+ policy-id u1))
      
      (ok {
        policy-id: policy-id,
        coverage-amount: coverage-amount,
        premium-paid: annual-premium,
        deductible: deductible
      })
    )
  )
)

;; Submit insurance claim
(define-public (submit-claim
  (incident-type uint)
  (claimed-amount uint)
  (incident-timestamp uint)
  (evidence-hash (string-ascii 64))
)
  (let (
    (user tx-sender)
    (claim-id (var-get next-claim-id))
    (user-policy (unwrap! (map-get? user-policies { user: user }) ERR-NOT-FOUND))
    (policy (unwrap! (map-get? insurance-policies { policy-id: (get active-policy-id user-policy) }) ERR-NOT-FOUND))
  )
    ;; Validate policy is active
    (asserts! (get is-active policy) ERR-INVALID-POLICY)
    (asserts! (< stacks-block-height (get end-block policy)) ERR-INVALID-POLICY)
    
    ;; Validate claimed amount doesn't exceed coverage
    (asserts! (<= claimed-amount (get coverage-amount policy)) ERR-INVALID-INPUT)
    
    ;; Create claim
    (map-set insurance-claims
      { claim-id: claim-id }
      {
        policy-id: (get active-policy-id user-policy),
        claimant: user,
        incident-type: incident-type,
        claimed-amount: claimed-amount,
        incident-timestamp: incident-timestamp,
        submission-timestamp: stacks-block-height,
        status: CLAIM-STATUS-PENDING,
        investigation-notes: "",
        evidence-hash: evidence-hash,
        approved-amount: u0,
        payment-timestamp: u0
      }
    )
    
    ;; Update user policy record
    (map-set user-policies
      { user: user }
      (merge user-policy {
        total-claims-made: (+ (get total-claims-made user-policy) u1),
        last-claim-date: stacks-block-height
      })
    )
    
    ;; Increment claim ID
    (var-set next-claim-id (+ claim-id u1))
    
    (ok claim-id)
  )
)

;; Process claim (administrative function)
(define-public (process-claim
  (claim-id uint)
  (approved bool)
  (approved-amount uint)
  (investigation-notes (string-ascii 512))
)
  (let (
    (claim (unwrap! (map-get? insurance-claims { claim-id: claim-id }) ERR-NOT-FOUND))
  )
    (asserts! (is-eq tx-sender (var-get contract-administrator)) ERR-UNAUTHORIZED)
    (asserts! (is-eq (get status claim) CLAIM-STATUS-PENDING) ERR-INVALID-INPUT)
    
    (let (
      (new-status (if approved CLAIM-STATUS-APPROVED CLAIM-STATUS-REJECTED))
      (final-amount (if approved approved-amount u0))
    )
      ;; Update claim status
      (map-set insurance-claims
        { claim-id: claim-id }
        (merge claim {
          status: new-status,
          approved-amount: final-amount,
          investigation-notes: investigation-notes
        })
      )
      
      ;; If approved, process payment
      (if approved
        (try! (process-payment claim-id final-amount))
        (ok u0)
      )
      
      (ok new-status)
    )
  )
)

;; Process payment for approved claim
(define-private (process-payment (claim-id uint) (amount uint))
  (let (
    (claim (unwrap! (map-get? insurance-claims { claim-id: claim-id }) ERR-NOT-FOUND))
    (policy (unwrap! (map-get? insurance-policies { policy-id: (get policy-id claim) }) ERR-NOT-FOUND))
  )
    ;; Check insurance pool has sufficient funds
    (asserts! (>= (var-get insurance-pool) amount) ERR-INSUFFICIENT-FUNDS)
    
    ;; Apply deductible
    (let (
      (deductible (get deductible policy))
      (net-payment (if (> amount deductible) (- amount deductible) u0))
    )
      ;; Record compensation
      (map-set compensations
        { claim-id: claim-id }
        {
          recipient: (get claimant claim),
          amount: net-payment,
          payment-block: stacks-block-height,
          transaction-hash: "",
          compensation-type: "THEFT_COMPENSATION"
        }
      )
      
      ;; Update claim with payment timestamp
      (map-set insurance-claims
        { claim-id: claim-id }
        (merge claim {
          status: CLAIM-STATUS-PAID,
          payment-timestamp: stacks-block-height
        })
      )
      
      ;; Deduct from insurance pool
      (var-set insurance-pool (- (var-get insurance-pool) net-payment))
      
      (ok net-payment)
    )
  )
)

;; Administrative function to add funds to insurance pool
(define-public (add-insurance-funds (amount uint))
  (begin
    (asserts! (is-eq tx-sender (var-get contract-administrator)) ERR-UNAUTHORIZED)
    (var-set insurance-pool (+ (var-get insurance-pool) amount))
    (ok (var-get insurance-pool))
  )
)

;; Read-only functions
(define-read-only (get-policy (policy-id uint))
  (map-get? insurance-policies { policy-id: policy-id })
)

(define-read-only (get-user-policy (user principal))
  (map-get? user-policies { user: user })
)

(define-read-only (get-claim (claim-id uint))
  (map-get? insurance-claims { claim-id: claim-id })
)

(define-read-only (get-compensation (claim-id uint))
  (map-get? compensations { claim-id: claim-id })
)

(define-read-only (get-policy-config (policy-type uint))
  (map-get? policy-configurations { policy-type: policy-type })
)

(define-read-only (get-insurance-pool-balance)
  (var-get insurance-pool)
)

(define-read-only (get-next-claim-id)
  (var-get next-claim-id)
)

(define-read-only (get-next-policy-id)
  (var-get next-policy-id)
)

;; Initialize contract
(begin
  (initialize-policy-configurations)
)