; Look for a violation of any required bound. Inputs are independent supersets.
(set-logic QF_BV)
(define-fun q () (_ BitVec 16) #x3001)
; Verify the low-half identity for every possible low product.
(declare-const lo (_ BitVec 16))
(define-fun m () (_ BitVec 16) (bvmul lo (bvneg #x2fff)))
; Both wide products are bounded by 65535 * Q. Neither can overflow u32.
(declare-const a (_ BitVec 16))
(declare-const b (_ BitVec 16))
(assert (bvule b q))
(define-fun hi () (_ BitVec 16)
  ((_ extract 31 16) (bvmul ((_ zero_extend 16) a) ((_ zero_extend 16) b))))
; mq_sub on two separately bounded high halves.
(declare-const x (_ BitVec 16))
(declare-const y (_ BitVec 16))
(assert (and (bvult x q) (bvult y q)))
(define-fun d () (_ BitVec 16) (bvsub x y))
(define-fun corrected () (_ BitVec 16)
  (bvadd d (bvand q (bvneg (bvlshr d #x000f)))))
; Use 32-bit intermediates to test for u16 storage overflow.
(declare-const u (_ BitVec 32))
(declare-const v (_ BitVec 32))
(assert (and (bvult u #x0000c004) (bvult v #x00003001)))
(assert (or
 (distinct (bvmul m q) lo)
 (bvuge hi q)
 (bvuge corrected q)
 (distinct corrected (ite (bvult x y) (bvsub (bvadd x q) y) d))
 (bvuge (bvadd u v) #x00010000)
 (bvuge (bvsub (bvadd u #x00003001) v) #x00010000)))
