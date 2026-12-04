// SPDX-FileCopyrightText: 2026 Forsway Scandinavia AB
// SPDX-License-Identifier: Apache-2.0

package lawfulintercept_test

import (
	"bytes"
	"testing"

	gojson "github.com/goccy/go-json"
	"github.com/omec-project/openapi/v2/models"
	smfctx "github.com/omec-project/smf/context"
	"go.mongodb.org/mongo-driver/v2/bson"
)

// throughTheDatastore stores sc as the datastore does and reads it back as a restart does:
// ToBsonM, the BSON codec both ways with nested documents as maps, and the decoding
// GetSMContextByRefInDB applies to what it reads.
func throughTheDatastore(t *testing.T, sc *smfctx.SMContext) *smfctx.SMContext {
	t.Helper()

	raw, err := bson.Marshal(smfctx.ToBsonM(sc))
	if err != nil {
		t.Fatalf("encoding the stored document as BSON: %v", err)
	}
	dec := bson.NewDecoder(bson.NewDocumentReader(bytes.NewReader(raw)))
	dec.DefaultDocumentMap()
	var read map[string]any
	if err = dec.Decode(&read); err != nil {
		t.Fatalf("decoding the stored document: %v", err)
	}
	asRead, err := gojson.Marshal(read)
	if err != nil {
		t.Fatalf("re-encoding the document as read: %v", err)
	}
	decoded := &smfctx.SMContext{}
	if err = gojson.Unmarshal(asRead, decoded); err != nil {
		t.Fatalf("decoding the session as read: %v", err)
	}

	return decoded
}

// storableSession is the least of a session that decodes once stored: the enumerations below
// refuse their zero value.
func storableSession(ref string) *smfctx.SMContext {
	return &smfctx.SMContext{
		Ref:                ref,
		AnType:             models.ACCESSTYPE__3_GPP_ACCESS,
		AMFProfile:         models.NFProfileDiscovery{NfType: models.NFTYPE_AMF, NfStatus: models.NFSTATUS_REGISTERED},
		SelectedPCFProfile: models.NFProfileDiscovery{NfType: models.NFTYPE_PCF, NfStatus: models.NFSTATUS_REGISTERED},
		DnnConfiguration:   models.DnnConfiguration{SscModes: models.SscModes{DefaultSscMode: models.SSCMODE_SSC_MODE_1}},
	}
}

// The Lawful Interception correlation identifier survives a restart of the SMF, all 64 bits of it:
// an F-SEID is not a number a float64 holds exactly.
func TestTheLICorrelationSurvivesTheDatastore(t *testing.T) {
	const correlation uint64 = 0x8877665544332211

	sc := storableSession("li-correlation-ref")
	sc.LiCorrelation = correlation
	read := throughTheDatastore(t, sc)
	if read.LiCorrelation != correlation {
		t.Errorf("the correlation read back as %#x, want %#x", read.LiCorrelation, correlation)
	}

	// And a session without one, as stored by a version that did not keep it, reads back as zero.
	if read := throughTheDatastore(t, storableSession("li-correlation-ref")); read.LiCorrelation != 0 {
		t.Errorf("a session stored without a correlation read back with %#x", read.LiCorrelation)
	}
}
