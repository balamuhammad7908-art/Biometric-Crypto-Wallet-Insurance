;; Fraud Pattern Analyzer Contract
;; Behavioral analysis engine for detecting suspicious transaction patterns

(define-constant ERR-UNAUTHORIZED (err u401))
(define-constant ERR-NOT-FOUND (err u404))
(define-constant ERR-ALREADY-EXISTS (err u409))

;; Risk levels
(define-constant RISK-LEVEL-MINIMAL u1)
(define-constant RISK-LEVEL-LOW u2)
(define-constant RISK-LEVEL-MEDIUM u3)
(define-constant RISK-LEVEL-HIGH u4)

;; Data variables
(define-data-var next-analysis-id uint u1)
(define-data-var contract-administrator principal tx-sender)

;; User behavioral profiles
(define-map user-behavioral-profiles
  { user: principal }
  {
    registration-block: uint,
    total-transactions: uint,
    avg-transaction-amount: uint,
    risk-score: uint,
    last-analysis: uint,
    baseline-established: bool
  }
)

;; Transaction analysis records
(define-map transaction-analyses
  { analysis-id: uint }
  {
    user: principal,
    transaction-hash: (string-ascii 64),
    transaction-amount: uint,
    transaction-timestamp: uint,
    location-hash: (string-ascii 64),
    device-fingerprint: (string-ascii 64),
    risk-score: uint,
    pattern-classification: uint,
    confidence-level: uint
  }
)

;; Fraud alerts
(define-map fraud-alerts
  { alert-id: uint }
  {
    user: principal,
    alert-type: (string-ascii 64),
    severity: uint,
    description: (string-ascii 256),
    transaction-hash: (string-ascii 64),
    triggered-at: uint,
    resolved: bool
  }
)

;; Transaction velocity tracking
(define-map transaction-velocity
  { user: principal, time-window: uint }
  {
    transaction-count: uint,
    total-amount: uint,
    last-reset: uint
  }
)

;; Register user for behavioral analysis
(define-public (register-user-profile)
  (let (
    (user tx-sender)
    (existing-profile (map-get? user-behavioral-profiles { user: user }))
  )
    (if (is-some existing-profile)
      ERR-ALREADY-EXISTS
      (begin
        (map-set user-behavioral-profiles
          { user: user }
          {
            registration-block: stacks-block-height,
            total-transactions: u0,
            avg-transaction-amount: u0,
            risk-score: RISK-LEVEL-MINIMAL,
            last-analysis: stacks-block-height,
            baseline-established: false
          }
        )
        (ok true)
      )
    )
  )
)

;; Analyze transaction for fraud patterns
(define-public (analyze-transaction
  (user principal)
  (transaction-hash (string-ascii 64))
  (transaction-amount uint)
  (location-hash (string-ascii 64))
  (device-fingerprint (string-ascii 64))
)
  (let (
    (profile (unwrap! (map-get? user-behavioral-profiles { user: user }) ERR-NOT-FOUND))
    (analysis-id (var-get next-analysis-id))
  )
    ;; Calculate basic risk score
    (let (
      (amount-risk (calculate-amount-risk profile transaction-amount))
      (velocity-risk (calculate-velocity-risk user))
      (total-risk (+ amount-risk velocity-risk))
      (normalized-risk (if (> total-risk u10) u10 total-risk))
    )
      ;; Record transaction analysis
      (map-set transaction-analyses
        { analysis-id: analysis-id }
        {
          user: user,
          transaction-hash: transaction-hash,
          transaction-amount: transaction-amount,
          transaction-timestamp: stacks-block-height,
          location-hash: location-hash,
          device-fingerprint: device-fingerprint,
          risk-score: normalized-risk,
          pattern-classification: (if (>= normalized-risk u6) u3 (if (>= normalized-risk u4) u2 u1)),
          confidence-level: (if (get baseline-established profile) u85 u60)
        }
      )
      
      ;; Update user behavioral profile
      (try! (update-behavioral-profile user transaction-amount))
      
      ;; Update transaction velocity
      (try! (update-transaction-velocity user transaction-amount))
      
      ;; Increment analysis ID
      (var-set next-analysis-id (+ analysis-id u1))
      
      (ok {
        analysis-id: analysis-id,
        risk-score: normalized-risk,
        pattern-classification: (if (>= normalized-risk u6) u3 (if (>= normalized-risk u4) u2 u1)),
        confidence-level: (if (get baseline-established profile) u85 u60)
      })
    )
  )
)

;; Calculate amount-based risk
(define-private (calculate-amount-risk (profile (tuple { registration-block: uint, total-transactions: uint, avg-transaction-amount: uint, risk-score: uint, last-analysis: uint, baseline-established: bool })) (amount uint))
  (if (get baseline-established profile)
    (let ((avg-amount (get avg-transaction-amount profile)))
      (if (> avg-amount u0)
        (let ((deviation-ratio (/ (* amount u100) avg-amount)))
          (if (or (< deviation-ratio u20) (> deviation-ratio u500))
            u5  ;; High deviation
            (if (or (< deviation-ratio u50) (> deviation-ratio u200))
              u3  ;; Medium deviation
              u1  ;; Normal deviation
            )
          )
        )
        u1
      )
    )
    u1  ;; No baseline, low risk
  )
)

;; Calculate velocity-based risk
(define-private (calculate-velocity-risk (user principal))
  (match (map-get? transaction-velocity { user: user, time-window: u144 })
    velocity
      (if (> (get transaction-count velocity) u10)
        u5  ;; High velocity
        (if (> (get transaction-count velocity) u5)
          u3  ;; Medium velocity
          u1  ;; Normal velocity
        )
      )
    u1  ;; No velocity data, low risk
  )
)

;; Update behavioral profile
(define-private (update-behavioral-profile (user principal) (transaction-amount uint))
  (let (
    (profile (unwrap! (map-get? user-behavioral-profiles { user: user }) ERR-NOT-FOUND))
    (new-total-transactions (+ (get total-transactions profile) u1))
    (new-avg-amount (/ (+ (* (get avg-transaction-amount profile) (get total-transactions profile)) transaction-amount) new-total-transactions))
  )
    (map-set user-behavioral-profiles
      { user: user }
      (merge profile {
        total-transactions: new-total-transactions,
        avg-transaction-amount: new-avg-amount,
        last-analysis: stacks-block-height,
        baseline-established: (>= new-total-transactions u10)
      })
    )
    (ok true)
  )
)

;; Update transaction velocity
(define-private (update-transaction-velocity (user principal) (amount uint))
  (let (
    (current-window u144) ;; 24-hour window
    (existing-velocity (map-get? transaction-velocity { user: user, time-window: current-window }))
  )
    (match existing-velocity
      velocity
        ;; Update existing velocity record
        (if (< (+ (get last-reset velocity) current-window) stacks-block-height)
          ;; Reset velocity window
          (map-set transaction-velocity
            { user: user, time-window: current-window }
            {
              transaction-count: u1,
              total-amount: amount,
              last-reset: stacks-block-height
            }
          )
          ;; Update existing window
          (map-set transaction-velocity
            { user: user, time-window: current-window }
            {
              transaction-count: (+ (get transaction-count velocity) u1),
              total-amount: (+ (get total-amount velocity) amount),
              last-reset: (get last-reset velocity)
            }
          )
        )
      ;; Create new velocity record
      (map-set transaction-velocity
        { user: user, time-window: current-window }
        {
          transaction-count: u1,
          total-amount: amount,
          last-reset: stacks-block-height
        }
      )
    )
    (ok true)
  )
)

;; Read-only functions
(define-read-only (get-user-profile (user principal))
  (map-get? user-behavioral-profiles { user: user })
)

(define-read-only (get-transaction-analysis (analysis-id uint))
  (map-get? transaction-analyses { analysis-id: analysis-id })
)

(define-read-only (get-fraud-alert (alert-id uint))
  (map-get? fraud-alerts { alert-id: alert-id })
)

(define-read-only (get-transaction-velocity (user principal) (time-window uint))
  (map-get? transaction-velocity { user: user, time-window: time-window })
)

(define-read-only (get-next-analysis-id)
  (var-get next-analysis-id)
)