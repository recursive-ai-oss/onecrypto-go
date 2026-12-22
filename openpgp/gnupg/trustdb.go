package gnupg

import "bytes"

const (
	trustRecordSize    = 40
	trustRecordVersion = 1
	trustRecordTrust   = 12
)

// TrustDB is what trustdb.gpg says: the options of GnuPG's trust model and the
// owner trust of keys. The computed validity it caches is not read.
type TrustDB struct {
	Version uint8
	// Options are those the database was made with.
	Options ClassicOptions
	// OwnerTrust lists the keys that have a value.
	OwnerTrust []TrustEntry
}

// ParseTrustDB reads a trust database.
func ParseTrustDB(data []byte, l Limits) (*TrustDB, error) {
	l = l.withDefaults()
	if len(data) == 0 || len(data)%trustRecordSize != 0 {
		return nil, malformed("trust database: size")
	}
	if len(data)/trustRecordSize > l.MaxTrustRecords {
		return nil, limited("trust database record")
	}
	if data[0] != trustRecordVersion || !bytes.Equal(data[1:4], []byte("gpg")) {
		return nil, malformed("trust database: no version record")
	}
	if data[4] != 3 {
		return nil, unsupported("this trust database version")
	}
	db := &TrustDB{Version: data[4], Options: ClassicOptions{
		Marginals: int(data[5]), Completes: int(data[6]), Depth: int(data[7]), MinCertLevel: int(data[9]),
	}}
	for r := data[trustRecordSize:]; len(r) > 0; r = r[trustRecordSize:] {
		// Type, reserved, fingerprint, owner trust.
		if r[0] == trustRecordTrust && r[22] != 0 {
			db.OwnerTrust = append(db.OwnerTrust, TrustEntry{bytes.Clone(r[2:22]), OwnerTrust(r[22])})
		}
	}
	return db, nil
}
