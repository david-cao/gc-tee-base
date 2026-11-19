package provision

import (
	"bytes"
	"crypto/sha512"
	"testing"
)

func TestWorkloadRTMRValueIsSingleExtendFromZero(t *testing.T) {
	commitment := Commitment([]byte("payload bytes"))

	digest := WorkloadRTMRDigest(commitment)
	h := sha512.New384()
	h.Write(make([]byte, RTMRSize)) // boot value: all zeros
	h.Write(digest[:])
	want := h.Sum(nil)

	got := WorkloadRTMRValue(commitment)
	if !bytes.Equal(got[:], want) {
		t.Fatalf("WorkloadRTMRValue = %x, want extend(0, digest) = %x", got, want)
	}
}

func TestWorkloadRTMRDigestDomainSeparated(t *testing.T) {
	commitment := Commitment([]byte("payload bytes"))

	// The extend digest must not be a plain hash of the commitment: anything
	// else in the guest hashing the commitment without our label must not
	// collide with the launcher's extend.
	plain := sha512.Sum384(commitment)
	digest := WorkloadRTMRDigest(commitment)
	if bytes.Equal(digest[:], plain[:]) {
		t.Fatal("RTMR digest equals unlabeled sha384(commitment); missing domain separation")
	}
}

func TestWorkloadRTMRValueDependsOnCommitment(t *testing.T) {
	a := WorkloadRTMRValue(Commitment([]byte("payload a")))
	b := WorkloadRTMRValue(Commitment([]byte("payload b")))
	if bytes.Equal(a[:], b[:]) {
		t.Fatal("different commitments produced the same RTMR[3] value")
	}
	a2 := WorkloadRTMRValue(Commitment([]byte("payload a")))
	if !bytes.Equal(a[:], a2[:]) {
		t.Fatal("RTMR[3] value is not deterministic")
	}
}
