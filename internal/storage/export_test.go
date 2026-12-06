package storage

// ReconcileAccountForTest exposes reconcileAccount so tests can interleave writes with scans.
func (m *QuotaManager) ReconcileAccountForTest(key string, scan func() (int64, error)) (int64, error) {
	return m.reconcileAccount(key, scan)
}
