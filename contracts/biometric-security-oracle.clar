;; Biometric Security Oracle Contract
;; Real-time monitoring of fingerprint, iris, and voice recognition authentication systems
;; This contract tracks and validates biometric authentication attempts with timestamps and success rates

;; Constants
(define-constant CONTRACT-OWNER tx-sender)
(define-constant ERR-UNAUTHORIZED (err u401))
(define-constant ERR-INVALID-INPUT (err u400))
(define-constant ERR-NOT-FOUND (err u404))
(define-constant ERR-ALREADY-EXISTS (err u409))
(define-constant ERR-INVALID-BIOMETRIC-TYPE (err u422))

;; Biometric authentication types
(define-constant BIOMETRIC-FINGERPRINT u1)
(define-constant BIOMETRIC-IRIS u2)
(define-constant BIOMETRIC-VOICE u3)

;; Security status levels
(define-constant SECURITY-LEVEL-HIGH u3)
(define-constant SECURITY-LEVEL-MEDIUM u2)
(define-constant SECURITY-LEVEL-LOW u1)
(define-constant SECURITY-LEVEL-COMPROMISED u0)

;; Data Variables
(define-data-var next-authentication-id uint u1)
(define-data-var contract-administrator principal CONTRACT-OWNER)

;; Data Maps
;; User authentication profiles
(define-map user-profiles
  { user: principal }
  {
    fingerprint-enabled: bool,
    iris-enabled: bool,
    voice-enabled: bool,
    security-level: uint,
    last-authentication: uint,
    total-attempts: uint,
    successful-attempts: uint,
    failed-attempts: uint,
    registration-block: uint
  }
)

;; Authentication event records
(define-map authentication-events
  { event-id: uint }
  {
    user: principal,
    biometric-type: uint,
    success: bool,
    timestamp: uint,
    device-id: (string-ascii 64),
    security-score: uint,
    location-hash: (string-ascii 64)
  }
)

;; Biometric device registrations
(define-map registered-devices
  { device-id: (string-ascii 64) }
  {
    owner: principal,
    device-type: uint,
    registration-block: uint,
    is-active: bool,
    security-level: uint
  }
)

;; Security threshold configurations
(define-map security-thresholds
  { biometric-type: uint }
  {
    min-success-rate: uint,
    max-failed-attempts: uint,
    lockout-duration: uint,
    confidence-threshold: uint
  }
)

;; User lockout tracking
(define-map user-lockouts
  { user: principal }
  {
    locked-until: uint,
    lockout-reason: (string-ascii 128),
    lockout-block: uint
  }
)

;; Events
(define-public (emit-authentication-event (user principal) (biometric-type uint) (success bool))
  (print {
    event: "biometric-authentication",
    user: user,
    biometric-type: biometric-type,
    success: success,
    timestamp: stacks-block-height
  })
)

;; Initialize security thresholds
(define-private (initialize-security-thresholds)
  (begin
    (map-set security-thresholds
      { biometric-type: BIOMETRIC-FINGERPRINT }
      {
        min-success-rate: u85,
        max-failed-attempts: u5,
        lockout-duration: u144, ;; ~24 hours in blocks
        confidence-threshold: u80
      }
    )
    (map-set security-thresholds
      { biometric-type: BIOMETRIC-IRIS }
      {
        min-success-rate: u90,
        max-failed-attempts: u3,
        lockout-duration: u144,
        confidence-threshold: u85
      }
    )
    (map-set security-thresholds
      { biometric-type: BIOMETRIC-VOICE }
      {
        min-success-rate: u75,
        max-failed-attempts: u7,
        lockout-duration: u72, ;; ~12 hours in blocks
        confidence-threshold: u70
      }
    )
  )
)

;; Public Functions

;; Register new user profile
(define-public (register-user-profile (fingerprint-enabled bool) (iris-enabled bool) (voice-enabled bool))
  (let (
    (user tx-sender)
    (existing-profile (map-get? user-profiles { user: user }))
  )
    (if (is-some existing-profile)
      ERR-ALREADY-EXISTS
      (begin
        (map-set user-profiles
          { user: user }
          {
            fingerprint-enabled: fingerprint-enabled,
            iris-enabled: iris-enabled,
            voice-enabled: voice-enabled,
            security-level: SECURITY-LEVEL-HIGH,
    last-authentication: stacks-block-height,
            total-attempts: u0,
            successful-attempts: u0,
            failed-attempts: u0,
    registration-block: stacks-block-height
          }
        )
        (ok true)
      )
    )
  )
)

;; Update user biometric settings
(define-public (update-biometric-settings (fingerprint-enabled bool) (iris-enabled bool) (voice-enabled bool))
  (let (
    (user tx-sender)
    (profile (unwrap! (map-get? user-profiles { user: user }) ERR-NOT-FOUND))
  )
    (map-set user-profiles
      { user: user }
      (merge profile {
        fingerprint-enabled: fingerprint-enabled,
        iris-enabled: iris-enabled,
        voice-enabled: voice-enabled
      })
    )
    (ok true)
  )
)

;; Register biometric device
(define-public (register-device (device-id (string-ascii 64)) (device-type uint))
  (let (
    (user tx-sender)
    (existing-device (map-get? registered-devices { device-id: device-id }))
  )
    (if (is-some existing-device)
      ERR-ALREADY-EXISTS
      (if (and (>= device-type BIOMETRIC-FINGERPRINT) (<= device-type BIOMETRIC-VOICE))
        (begin
          (map-set registered-devices
            { device-id: device-id }
            {
              owner: user,
              device-type: device-type,
      registration-block: stacks-block-height,
              is-active: true,
              security-level: SECURITY-LEVEL-HIGH
            }
          )
          (ok true)
        )
        ERR-INVALID-BIOMETRIC-TYPE
      )
    )
  )
)

;; Record authentication attempt
(define-public (record-authentication
  (user principal)
  (biometric-type uint)
  (success bool)
  (device-id (string-ascii 64))
  (security-score uint)
  (location-hash (string-ascii 64))
)
  (let (
    (profile (unwrap! (map-get? user-profiles { user: user }) ERR-NOT-FOUND))
    (device (unwrap! (map-get? registered-devices { device-id: device-id }) ERR-NOT-FOUND))
    (lockout (map-get? user-lockouts { user: user }))
    (event-id (var-get next-authentication-id))
  )
    ;; Check if user is locked out
    (asserts! (or (is-none lockout) (< (get lockout-until (unwrap-panic lockout)) stacks-block-height)) ERR-UNAUTHORIZED)
    
    ;; Validate device belongs to user
    (asserts! (is-eq (get owner device) user) ERR-UNAUTHORIZED)
    
    ;; Validate biometric type
    (asserts! (and (>= biometric-type BIOMETRIC-FINGERPRINT) (<= biometric-type BIOMETRIC-VOICE)) ERR-INVALID-BIOMETRIC-TYPE)
    
    ;; Record the authentication event
    (map-set authentication-events
      { event-id: event-id }
      {
        user: user,
        biometric-type: biometric-type,
        success: success,
        timestamp: stacks-block-height,
        device-id: device-id,
        security-score: security-score,
        location-hash: location-hash
      }
    )
    
    ;; Update user profile statistics
    (map-set user-profiles
      { user: user }
      (merge profile {
        last-authentication: stacks-block-height,
        total-attempts: (+ (get total-attempts profile) u1),
        successful-attempts: (if success (+ (get successful-attempts profile) u1) (get successful-attempts profile)),
        failed-attempts: (if success (get failed-attempts profile) (+ (get failed-attempts profile) u1))
      })
    )
    
    ;; Increment event ID counter
    (var-set next-authentication-id (+ event-id u1))
    
    ;; Emit authentication event
    (try! (emit-authentication-event user biometric-type success))
    
    ;; Check for security violations and update security level
    (try! (evaluate-security-status user))
    
    (ok event-id)
  )
)

;; Evaluate and update user security status
(define-private (evaluate-security-status (user principal))
  (let (
    (profile (unwrap! (map-get? user-profiles { user: user }) ERR-NOT-FOUND))
    (total-attempts (get total-attempts profile))
    (failed-attempts (get failed-attempts profile))
    (success-rate (if (> total-attempts u0) (* (/ (get successful-attempts profile) total-attempts) u100) u100))
  )
    (let (
      (new-security-level
        (if (< success-rate u50)
          SECURITY-LEVEL-COMPROMISED
          (if (< success-rate u75)
            SECURITY-LEVEL-LOW
            (if (< success-rate u90)
              SECURITY-LEVEL-MEDIUM
              SECURITY-LEVEL-HIGH
            )
          )
        )
      )
    )
      ;; Update security level
      (map-set user-profiles
        { user: user }
        (merge profile { security-level: new-security-level })
      )
      
      ;; Apply lockout if necessary
      (if (and (>= failed-attempts u5) (is-eq new-security-level SECURITY-LEVEL-COMPROMISED))
        (map-set user-lockouts
          { user: user }
          {
            locked-until: (+ stacks-block-height u144),
            lockout-reason: "Too many failed authentication attempts",
            lockout-block: stacks-block-height
          }
        )
        true
      )
      (ok new-security-level)
    )
  )
)

;; Administrative function to unlock user
(define-public (unlock-user (user principal))
  (begin
    (asserts! (is-eq tx-sender (var-get contract-administrator)) ERR-UNAUTHORIZED)
    (map-delete user-lockouts { user: user })
    (ok true)
  )
)

;; Read-only functions

;; Get user profile
(define-read-only (get-user-profile (user principal))
  (map-get? user-profiles { user: user })
)

;; Get authentication event
(define-read-only (get-authentication-event (event-id uint))
  (map-get? authentication-events { event-id: event-id })
)

;; Get device information
(define-read-only (get-device-info (device-id (string-ascii 64)))
  (map-get? registered-devices { device-id: device-id })
)

;; Get security thresholds
(define-read-only (get-security-thresholds (biometric-type uint))
  (map-get? security-thresholds { biometric-type: biometric-type })
)

;; Get user lockout status
(define-read-only (get-lockout-status (user principal))
  (map-get? user-lockouts { user: user })
)

;; Check if user is currently locked
(define-read-only (is-user-locked (user principal))
  (match (map-get? user-lockouts { user: user })
    lockout (> (get lockout-until lockout) stacks-block-height)
    false
  )
)

;; Calculate user success rate
(define-read-only (get-user-success-rate (user principal))
  (match (map-get? user-profiles { user: user })
    profile
      (let ((total (get total-attempts profile)))
        (if (> total u0)
          (ok (* (/ (get successful-attempts profile) total) u100))
          (ok u100)
        )
      )
    ERR-NOT-FOUND
  )
)

;; Get current authentication event ID
(define-read-only (get-next-event-id)
  (var-get next-authentication-id)
)

;; Initialize contract
(begin
  (initialize-security-thresholds)
)

;; title: biometric-security-oracle
;; version:
;; summary:
;; description:

;; traits
;;

;; token definitions
;;

;; constants
;;

;; data vars
;;

;; data maps
;;

;; public functions
;;

;; read only functions
;;

;; private functions
;;

