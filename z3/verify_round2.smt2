; Bounded local equivalences. "unsat" means no violating input exists.
(set-logic QF_BV)
; 1. At every lane update, capping at u32::MAX preserves the decision.
; other is any nonnegative contribution from the rest of the vector.
; The 64-bit total has room for all 1024 squares (at most 2^40).
(declare-const lane (_ BitVec 32))
(declare-const coef (_ BitVec 16))
(declare-const other (_ BitVec 41))
(define-fun signed () (_ BitVec 32) ((_ sign_extend 16) coef))
(define-fun sq () (_ BitVec 32) (bvmul signed signed))
(define-fun wrapped () (_ BitVec 32) (bvadd lane sq))
(define-fun sat () (_ BitVec 32) (ite (bvult wrapped lane) #xffffffff wrapped))
(define-fun total ((x (_ BitVec 32))) (_ BitVec 64)
 (bvadd ((_ zero_extend 23) other) ((_ zero_extend 32) x)))
(define-fun bound () (_ BitVec 64) (_ bv34034726 64))
(define-fun bad-sat () Bool
 (or (bvugt sq #x40000000)
     (distinct (bvule (total sat) bound)
       (bvule (bvadd (total lane) ((_ zero_extend 32) sq)) bound))))
; 2. A decoder step. The header occupies the high byte. For a legal unary
; prefix, 0..15 zeros then 1, clz must return the number of zeros.
(declare-const buf (_ BitVec 64))
(declare-const n (_ BitVec 64))
(define-fun unary () (_ BitVec 64) (bvshl buf (_ bv8 64)))
(define-fun clz-spec () Bool
 (and (bvule n (_ bv64 64))
      (or (= n (_ bv64 64)) (= ((_ extract 63 63) (bvshl unary n)) #b1))
      (= (bvlshr unary (bvsub (_ bv64 64) n)) (_ bv0 64))))
(define-fun hi () (_ BitVec 16) ((_ extract 15 0) n))
(define-fun neg () Bool (= ((_ extract 63 63) buf) #b1))
(define-fun sign () (_ BitVec 16) (ite neg #xffff #x0000))
(define-fun low () (_ BitVec 16) ((_ zero_extend 9) ((_ extract 62 56) buf)))
(define-fun mag () (_ BitVec 16) (bvor low (bvshl hi #x0007)))
(define-fun flag () (_ BitVec 16) (ite (= mag #x0000) sign mag))
(define-fun illegal () Bool
 (or (= ((_ extract 63 48) unary) #x0000) (and neg (= mag #x0000))))
(define-fun consumed () (_ BitVec 64) (bvadd n (_ bv9 64)))
(define-fun bad-decode () Bool
 (and clz-spec
  (or (distinct (bvugt flag #x07ff) illegal)
      (and (not illegal)
       (or (distinct (bvsub (bvxor mag sign) sign)
                     (ite neg (bvneg mag) mag))
           (distinct (bvshl (bvshl buf (_ bv9 64)) n) (bvshl buf consumed))
           (bvugt consumed (_ bv24 64)))))))
; Bitwise OR of flags exceeds 2047 exactly when any individual flag does.
(declare-const prev (_ BitVec 16))
(define-fun bad-flag () Bool
 (distinct (bvugt (bvor prev flag) #x07ff)
           (or (bvugt prev #x07ff) (bvugt flag #x07ff))))

; 3. Padding a short read with zeros cannot supply the terminator. Model
; the remaining bit count after dropping the leading offset. The lower
; 64-rem bits must be zero, and a valid code must fit entirely inside rem.
(declare-const rem (_ BitVec 64))
(define-fun bad-tail () Bool
  (and clz-spec (not illegal) (bvule rem (_ bv64 64))
       (= (bvshl buf rem) (_ bv0 64))
       (bvugt consumed rem)))
; 4. A single legal pair with an arbitrary starting offset fits in 64 bits.
(declare-const offs (_ BitVec 16))
(declare-const len1 (_ BitVec 16))
(declare-const len2 (_ BitVec 16))
(define-fun bad-pair () Bool
 (and (bvule offs #x0007) (bvule len1 #x0018) (bvule len2 #x0018)
      (bvugt (bvadd offs len1 len2) #x0040)))
; 5. Low padding bits from a rounded-up byte count equal (-bit) & 7.
(declare-const bit (_ BitVec 16))
(define-fun pad () (_ BitVec 16) (bvand (bvneg bit) #x0007))
(define-fun rounded () (_ BitVec 16) (bvand (bvadd bit #x0007) #xfff8))
(define-fun bad-pad () Bool
 (and (bvule bit (_ bv12288 16)) (distinct pad (bvsub rounded bit))))

; 6. The 576-byte specialization. Each batch is 72 bits. Compare each
; two-byte extraction with its corresponding direct 9-bit slice.
(declare-const block (_ BitVec 72))
(define-fun code0 () (_ BitVec 16) (bvand (bvlshr ((_ extract 71 56) block) (_ bv7 16)) #x01ff))
(define-fun code1 () (_ BitVec 16) (bvand (bvlshr ((_ extract 63 48) block) (_ bv6 16)) #x01ff))
(define-fun code2 () (_ BitVec 16) (bvand (bvlshr ((_ extract 55 40) block) (_ bv5 16)) #x01ff))
(define-fun code3 () (_ BitVec 16) (bvand (bvlshr ((_ extract 47 32) block) (_ bv4 16)) #x01ff))
(define-fun code4 () (_ BitVec 16) (bvand (bvlshr ((_ extract 39 24) block) (_ bv3 16)) #x01ff))
(define-fun code5 () (_ BitVec 16) (bvand (bvlshr ((_ extract 31 16) block) (_ bv2 16)) #x01ff))
(define-fun code6 () (_ BitVec 16) (bvand (bvlshr ((_ extract 23 8) block) (_ bv1 16)) #x01ff))
(define-fun code7 () (_ BitVec 16) (bvand (bvlshr ((_ extract 15 0) block) (_ bv0 16)) #x01ff))
(declare-const code (_ BitVec 16))
(define-fun mask9 () (_ BitVec 16) (bvneg (bvlshr code #x0008)))
(define-fun mag9 () (_ BitVec 16) (bvand (bvlshr code #x0001) #x007f))
(define-fun bad9 () Bool
 (and (bvule code #x01ff)
      (or (distinct (= code #x0101)
                    (and (= mag9 #x0000) (bvuge code #x0100) (= (bvand code #x0001) #x0001)))
          (distinct (bvsub (bvxor mag9 mask9) mask9)
                    (ite (bvuge code #x0100) (bvneg mag9) mag9)))))
(assert (or bad-sat bad-decode bad-flag bad-tail bad-pair bad-pad bad9
 (distinct code0 ((_ zero_extend 7) ((_ extract 71 63) block)))
 (distinct code1 ((_ zero_extend 7) ((_ extract 62 54) block)))
 (distinct code2 ((_ zero_extend 7) ((_ extract 53 45) block)))
 (distinct code3 ((_ zero_extend 7) ((_ extract 44 36) block)))
 (distinct code4 ((_ zero_extend 7) ((_ extract 35 27) block)))
 (distinct code5 ((_ zero_extend 7) ((_ extract 26 18) block)))
 (distinct code6 ((_ zero_extend 7) ((_ extract 17 9) block)))
 (distinct code7 ((_ zero_extend 7) ((_ extract 8 0) block)))))
(check-sat)
