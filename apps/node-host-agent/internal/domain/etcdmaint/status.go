// status.go — `endpoint status`, `member list`, and `endpoint health`
// JSON decoders and member-ID formatting shared by etcdmaint and etcdguard.
package etcdmaint

import (
	"context"
	"encoding/json/jsontext"
	json "encoding/json/v2"
	"errors"
	"fmt"
	"strconv"
)

// EndpointStatus captures the fields of one `endpoint status -w json`
// entry needed by rescue and HA rolling-defrag orchestration.
type EndpointStatus struct {
	Endpoint         string
	MemberID         uint64
	DBSize           int64
	DBSizeInUse      int64
	Revision         int64
	Leader           uint64
	IsLearner        bool
	RaftIndex        uint64
	RaftAppliedIndex uint64
}

// endpointStatus keeps internal callers inside etcdmaint concise.
type endpointStatus = EndpointStatus

// MemberInfo captures one member row from `etcdctl member list -w json`.
type MemberInfo struct {
	ID         uint64   `json:"ID"`
	Name       string   `json:"name"`
	PeerURLs   []string `json:"peerURLs"`
	ClientURLs []string `json:"clientURLs"`
	IsLearner  bool     `json:"isLearner"`
}

// EndpointHealth captures one entry from `etcdctl endpoint health -w json`.
type EndpointHealth struct {
	Endpoint string `json:"endpoint"`
	Health   bool   `json:"health"`
	Took     string `json:"took"`
	Error    string `json:"error"`
}

// FormatMemberID renders an etcd uint64 member ID as the lowercase hex
// string accepted by `etcdctl move-leader <id>`.
func FormatMemberID(id uint64) string {
	return strconv.FormatUint(id, 16)
}

// ParseClusterStatusJSON decodes all entries from `etcdctl endpoint status [-w json]`.
func ParseClusterStatusJSON(b []byte) ([]EndpointStatus, error) {
	var arr []struct {
		Endpoint string `json:"Endpoint"`
		Status   struct {
			Header struct {
				MemberID uint64 `json:"member_id"`
				Revision int64  `json:"revision"`
			} `json:"header"`
			DBSize           int64  `json:"dbSize"`
			DBSizeInUse      int64  `json:"dbSizeInUse"`
			Leader           uint64 `json:"leader"`
			IsLearner        bool   `json:"isLearner"`
			RaftIndex        uint64 `json:"raftIndex"`
			RaftAppliedIndex uint64 `json:"raftAppliedIndex"`
		} `json:"Status"`
	}
	if err := json.Unmarshal(b, &arr); err != nil {
		return nil, fmt.Errorf("parse status json: %w", err)
	}
	if len(arr) == 0 {
		return nil, errors.New("parse status json: empty endpoint list")
	}
	out := make([]EndpointStatus, len(arr))
	for i, item := range arr {
		st := item.Status
		out[i] = EndpointStatus{
			Endpoint:         item.Endpoint,
			MemberID:         st.Header.MemberID,
			DBSize:           st.DBSize,
			DBSizeInUse:      st.DBSizeInUse,
			Revision:         st.Header.Revision,
			Leader:           st.Leader,
			IsLearner:        st.IsLearner,
			RaftIndex:        st.RaftIndex,
			RaftAppliedIndex: st.RaftAppliedIndex,
		}
	}
	return out, nil
}

// ParseStatusJSON decodes `etcdctl endpoint status -w json` element[0].
func ParseStatusJSON(b []byte) (EndpointStatus, error) {
	arr, err := ParseClusterStatusJSON(b)
	if err != nil {
		return EndpointStatus{}, err
	}
	return arr[0], nil
}

func parseStatusJSON(b []byte) (endpointStatus, error) {
	return ParseStatusJSON(b)
}

// ParseMemberListJSON decodes `etcdctl member list -w json`.
func ParseMemberListJSON(b []byte) ([]MemberInfo, error) {
	var ml struct {
		Members []MemberInfo `json:"members"`
	}
	if err := json.Unmarshal(b, &ml,
		jsontext.AllowInvalidUTF8(true),
		jsontext.AllowDuplicateNames(true)); err != nil {
		return nil, fmt.Errorf("parse etcd member list: %w", err)
	}
	return ml.Members, nil
}

// ParseEndpointHealthJSON decodes `etcdctl endpoint health -w json`.
func ParseEndpointHealthJSON(b []byte) ([]EndpointHealth, error) {
	var arr []EndpointHealth
	if err := json.Unmarshal(b, &arr); err != nil {
		return nil, fmt.Errorf("parse endpoint health json: %w", err)
	}
	if len(arr) == 0 {
		return nil, errors.New("parse endpoint health json: empty health list")
	}
	return arr, nil
}

// status fetches `endpoint status -w json` and parses element[0].
func (r *rescuer) status(ctx context.Context) (endpointStatus, error) {
	b, err := r.etcdctl(ctx, "", "endpoint", "status", "-w", "json")
	if err != nil {
		return endpointStatus{}, err
	}
	return parseStatusJSON(b)
}
