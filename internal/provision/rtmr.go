// RTMR[3] workload binding (Intel TDX only).
//
// The commitment measured into vTPM PCR 13 travels under Google's root. On
// TDX the launcher additionally extends RTMR[3] — zero at boot, reserved for
// userspace — with a digest of the same commitment, placing the workload
// identity inside the Intel-signed quote as well. A verifier recomputes the
// expected register value from the commitment alone, so `verify -commitment`
// needs no payload knowledge, and the Google-rooted (PCR 13) and
// Intel-rooted (RTMR[3]) claims must agree.
package provision

import (
	"crypto/sha512"
)

// rtmr3Label domain-separates the RTMR[3] extend digest from every other use
// of the commitment. NUL-terminated like the other protocol labels.
const rtmr3Label = "gc-tee-base/rtmr3/v1\x00"

// RTMRSize is the size of a TDX runtime measurement register (SHA-384).
const RTMRSize = 48

// WorkloadRTMRDigest is the SHA-384 digest the launcher extends into RTMR[3]
// exactly once, after measuring the commitment into PCR 13 and before
// sealing: sha384(label || commitment).
func WorkloadRTMRDigest(commitment []byte) [RTMRSize]byte {
	h := sha512.New384()
	h.Write([]byte(rtmr3Label))
	h.Write(commitment)
	var out [RTMRSize]byte
	copy(out[:], h.Sum(nil))
	return out
}

// WorkloadRTMRValue is the RTMR[3] register value a verifier must find in the
// quote of a provisioned TDX VM: a single extend of WorkloadRTMRDigest over
// the zero register, sha384(zeros[48] || digest).
func WorkloadRTMRValue(commitment []byte) [RTMRSize]byte {
	digest := WorkloadRTMRDigest(commitment)
	h := sha512.New384()
	h.Write(make([]byte, RTMRSize))
	h.Write(digest[:])
	var out [RTMRSize]byte
	copy(out[:], h.Sum(nil))
	return out
}
