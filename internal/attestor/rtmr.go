package attestor

import (
	"fmt"

	"github.com/google/go-tdx-guest/rtmr"

	"github.com/davidcao20/gc-tee-base/internal/provision"
)

// ExtendWorkloadRTMR extends TDX RTMR[3] with the workload commitment digest
// through the kernel's TDX guest interface (configfs-tsm rtmrs, or the
// tdx_guest measurements sysfs on kernels >= 6.16). The launcher calls it
// exactly once on TDX machines, between measuring the commitment into PCR 13
// and sealing — a failure is fatal: evidence from a TDX VM must never show a
// provisioned PCR 13 alongside a stale RTMR[3].
func ExtendWorkloadRTMR(commitment []byte) error {
	digest := provision.WorkloadRTMRDigest(commitment)
	if err := rtmr.ExtendDigest(3, digest[:]); err != nil {
		return fmt.Errorf("extending RTMR[3] with the workload commitment: %w", err)
	}
	return nil
}
