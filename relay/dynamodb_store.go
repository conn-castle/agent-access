package relay

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/feature/dynamodb/attributevalue"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb/types"
	"github.com/conn-castle/agent-access/protocol"
	pb "github.com/conn-castle/agent-access/protocol/gen/go/agentaccessv1"
	"google.golang.org/protobuf/proto"
)

const (
	ddbGSI1Name = "GSI1"
	ddbGSI2Name = "GSI2"
	ddbGSI3Name = "GSI3"

	ddbEntityAccount   = "ACCOUNT"
	ddbEntityAppleSub  = "APPLE_SUB"
	ddbEntityOrigTx    = "ORIG_TX"
	ddbEntityUserChain = "USER_CHAIN"
	ddbEntityNotif     = "NOTIF"
	ddbEntityToken     = "TOKEN"
	ddbEntityDevice    = "DEVICE"
	ddbEntityHost      = "HOST"
	ddbEntityPairing   = "PAIRING"
	ddbEntityRequest   = "REQUEST"
	ddbEntityActiveReq = "ACTIVE_REQ"
	ddbEntityWSConn    = "WS_CONN"
	ddbEntityWSMac     = "WS_MAC"
	ddbEntityAPNsJWT   = "APNS_JWT"

	ddbRelayModeServerless = "serverless"

	requestTTLGraceSeconds = int64(7 * 24 * 3600)
	maxBatchAttempts       = 10
)

// DynamoDBAPI defines the DynamoDB client operations required by DynamoDBStore.
type DynamoDBAPI interface {
	GetItem(ctx context.Context, params *dynamodb.GetItemInput, optFns ...func(*dynamodb.Options)) (*dynamodb.GetItemOutput, error)
	PutItem(ctx context.Context, params *dynamodb.PutItemInput, optFns ...func(*dynamodb.Options)) (*dynamodb.PutItemOutput, error)
	UpdateItem(ctx context.Context, params *dynamodb.UpdateItemInput, optFns ...func(*dynamodb.Options)) (*dynamodb.UpdateItemOutput, error)
	DeleteItem(ctx context.Context, params *dynamodb.DeleteItemInput, optFns ...func(*dynamodb.Options)) (*dynamodb.DeleteItemOutput, error)
	Query(ctx context.Context, params *dynamodb.QueryInput, optFns ...func(*dynamodb.Options)) (*dynamodb.QueryOutput, error)
	BatchGetItem(ctx context.Context, params *dynamodb.BatchGetItemInput, optFns ...func(*dynamodb.Options)) (*dynamodb.BatchGetItemOutput, error)
	BatchWriteItem(ctx context.Context, params *dynamodb.BatchWriteItemInput, optFns ...func(*dynamodb.Options)) (*dynamodb.BatchWriteItemOutput, error)
	TransactWriteItems(ctx context.Context, params *dynamodb.TransactWriteItemsInput, optFns ...func(*dynamodb.Options)) (*dynamodb.TransactWriteItemsOutput, error)
}

var _ DynamoDBAPI = (*dynamodb.Client)(nil)

// DynamoDBStore implements relay.Store backed by a single-table DynamoDB layout
// aligned with infra/lib/agent-access-stack.ts.
type DynamoDBStore struct {
	client    DynamoDBAPI
	tableName string
}

var _ Store = (*DynamoDBStore)(nil)

// NewDynamoDBStore constructs a DynamoDBStore targeting tableName.
func NewDynamoDBStore(client DynamoDBAPI, tableName string) (*DynamoDBStore, error) {
	if client == nil {
		return nil, errors.New("dynamodb client is required")
	}
	tableName = strings.TrimSpace(tableName)
	if tableName == "" {
		return nil, errors.New("dynamodb table name is required")
	}
	return &DynamoDBStore{
		client:    client,
		tableName: tableName,
	}, nil
}

type ddbAccountItem struct {
	PK                 string `dynamodbav:"pk"`
	SK                 string `dynamodbav:"sk"`
	EntityType         string `dynamodbav:"entity_type"`
	UserID             string `dynamodbav:"user_id"`
	AppleSubject       string `dynamodbav:"apple_subject,omitempty"`
	KeyID              string `dynamodbav:"key_id,omitempty"`
	OriginalTxID       string `dynamodbav:"original_tx_id,omitempty"`
	EntitledUntil      int64  `dynamodbav:"entitled_until"`
	EntitledUntilNS    int64  `dynamodbav:"entitled_until_ns"`
	LastRequeryAt      int64  `dynamodbav:"last_requery_at"`
	LastRequeryAtNS    int64  `dynamodbav:"last_requery_at_ns"`
	LastRequeriedUntil int64  `dynamodbav:"last_requeried_until"`
	EntitlementVersion int64  `dynamodbav:"entitlement_version"`
	CreatedAt          int64  `dynamodbav:"created_at"`
	CreatedAtNS        int64  `dynamodbav:"created_at_ns"`
}

type ddbAppleSubItem struct {
	PK           string `dynamodbav:"pk"`
	SK           string `dynamodbav:"sk"`
	EntityType   string `dynamodbav:"entity_type"`
	AppleSubject string `dynamodbav:"apple_subject"`
	UserID       string `dynamodbav:"user_id"`
}

type ddbOrigTxItem struct {
	PK                  string `dynamodbav:"pk"`
	SK                  string `dynamodbav:"sk"`
	GSI1PK              string `dynamodbav:"gsi1_pk"`
	GSI1SK              string `dynamodbav:"gsi1_sk"`
	EntityType          string `dynamodbav:"entity_type"`
	OriginalTxID        string `dynamodbav:"original_tx_id"`
	UserID              string `dynamodbav:"user_id"`
	EntitledUntil       int64  `dynamodbav:"entitled_until"`
	EntitledUntilNS     int64  `dynamodbav:"entitled_until_ns"`
	Revoked             bool   `dynamodbav:"revoked"`
	LastSignedDate      int64  `dynamodbav:"last_signed_date"`
	LastSignedDateNS    int64  `dynamodbav:"last_signed_date_ns"`
	LastRequeriedUntil  int64  `dynamodbav:"last_requeried_until"`
	LastRequeryAt       int64  `dynamodbav:"last_requery_at"`
	LastRequeryAtNS     int64  `dynamodbav:"last_requery_at_ns"`
	RequeryClaimVersion uint64 `dynamodbav:"requery_claim_version"`
}

type ddbUserChainItem struct {
	PK           string `dynamodbav:"pk"`
	SK           string `dynamodbav:"sk"`
	EntityType   string `dynamodbav:"entity_type"`
	UserID       string `dynamodbav:"user_id"`
	OriginalTxID string `dynamodbav:"original_tx_id"`
}

type ddbNotifItem struct {
	PK               string `dynamodbav:"pk"`
	SK               string `dynamodbav:"sk"`
	EntityType       string `dynamodbav:"entity_type"`
	NotificationUUID string `dynamodbav:"notification_uuid"`
	TTL              int64  `dynamodbav:"ttl"`
}

type ddbActiveReqPointerItem struct {
	PK         string `dynamodbav:"pk"`
	SK         string `dynamodbav:"sk"`
	EntityType string `dynamodbav:"entity_type"`
	RequestID  string `dynamodbav:"request_id"`
	UserID     string `dynamodbav:"user_id"`
	CreatedAt  int64  `dynamodbav:"created_at"`
	TTL        int64  `dynamodbav:"ttl"`
}

type ddbTokenItem struct {
	PK         string `dynamodbav:"pk"`
	SK         string `dynamodbav:"sk"`
	GSI1PK     string `dynamodbav:"gsi1_pk"`
	GSI1SK     string `dynamodbav:"gsi1_sk"`
	EntityType string `dynamodbav:"entity_type"`
	TokenHash  string `dynamodbav:"token_hash"`
	Kind       int    `dynamodbav:"kind"`
	UserID     string `dynamodbav:"user_id"`
	DeviceID   string `dynamodbav:"device_id,omitempty"`
	HostID     string `dynamodbav:"host_id,omitempty"`
	Platform   int32  `dynamodbav:"platform,omitempty"`
}

type ddbDeviceItem struct {
	PK              string `dynamodbav:"pk"`
	SK              string `dynamodbav:"sk"`
	GSI2PK          string `dynamodbav:"gsi2_pk"`
	GSI2SK          string `dynamodbav:"gsi2_sk"`
	EntityType      string `dynamodbav:"entity_type"`
	DeviceID        string `dynamodbav:"device_id"`
	UserID          string `dynamodbav:"user_id"`
	Name            string `dynamodbav:"name"`
	Platform        int32  `dynamodbav:"platform"`
	APNSToken       string `dynamodbav:"apns_token,omitempty"`
	APNsGeneration  uint64 `dynamodbav:"apns_gen,omitempty"`
	APNsUpdatedAtMS int64  `dynamodbav:"apns_updated_at_ms,omitempty"`
	TokenHash       []byte `dynamodbav:"token_hash,omitempty"`
	CreatedAt       int64  `dynamodbav:"created_at"`
	CreatedAtNS     int64  `dynamodbav:"created_at_ns"`
}

type ddbHostItem struct {
	PK          string `dynamodbav:"pk"`
	SK          string `dynamodbav:"sk"`
	EntityType  string `dynamodbav:"entity_type"`
	HostID      string `dynamodbav:"host_id"`
	UserID      string `dynamodbav:"user_id"`
	Name        string `dynamodbav:"name"`
	TokenHash   []byte `dynamodbav:"token_hash,omitempty"`
	CreatedAt   int64  `dynamodbav:"created_at"`
	CreatedAtNS int64  `dynamodbav:"created_at_ns"`
}

type ddbPairingItem struct {
	PK               string `dynamodbav:"pk"`
	SK               string `dynamodbav:"sk"`
	EntityType       string `dynamodbav:"entity_type"`
	LookupID         string `dynamodbav:"lookup_id"`
	HostEphemeralPub []byte `dynamodbav:"host_ephemeral_pub"`
	PubMAC           []byte `dynamodbav:"pub_mac"`
	HostName         string `dynamodbav:"host_name"`
	PollTokenHash    []byte `dynamodbav:"poll_token_hash"`
	ExpiresAt        int64  `dynamodbav:"expires_at"`
	ExpiresAtNS      int64  `dynamodbav:"expires_at_ns"`
	TTL              int64  `dynamodbav:"ttl"`
	Generation       int64  `dynamodbav:"generation"`
	Approved         bool   `dynamodbav:"approved"`
	HostID           string `dynamodbav:"host_id,omitempty"`
	HPKEEnc          []byte `dynamodbav:"hpke_enc,omitempty"`
	HPKECiphertext   []byte `dynamodbav:"hpke_ciphertext,omitempty"`
}

type ddbRequestItem struct {
	PK                string  `dynamodbav:"pk"`
	SK                string  `dynamodbav:"sk"`
	GSI3PK            string  `dynamodbav:"gsi3_pk"`
	GSI3SK            string  `dynamodbav:"gsi3_sk"`
	EntityType        string  `dynamodbav:"entity_type"`
	RelayMode         string  `dynamodbav:"relay_mode,omitempty"`
	ID                string  `dynamodbav:"id"`
	UserID            string  `dynamodbav:"user_id"`
	HostID            string  `dynamodbav:"host_id"`
	State             int32   `dynamodbav:"state"`
	CreatedAt         int64   `dynamodbav:"created_at"`
	TriggerAt         int64   `dynamodbav:"trigger_at"`
	EscalateAt        int64   `dynamodbav:"escalate_at"`
	ExpiresAt         int64   `dynamodbav:"expires_at"`
	TTL               int64   `dynamodbav:"ttl"`
	ActiveDeviceID    *string `dynamodbav:"active_device_id,omitempty"`
	Attempt           uint32  `dynamodbav:"attempt"`
	SnoozeUntil       *int64  `dynamodbav:"snooze_until,omitempty"`
	PayloadPresent    bool    `dynamodbav:"payload_present,omitempty"`
	PayloadVersion    uint32  `dynamodbav:"payload_version,omitempty"`
	PayloadSalt       []byte  `dynamodbav:"payload_salt,omitempty"`
	PayloadCiphertext []byte  `dynamodbav:"payload_ciphertext,omitempty"`

	DenyReasonPresent    bool   `dynamodbav:"deny_reason_present,omitempty"`
	DenyReasonVersion    uint32 `dynamodbav:"deny_reason_version,omitempty"`
	DenyReasonSalt       []byte `dynamodbav:"deny_reason_salt,omitempty"`
	DenyReasonCiphertext []byte `dynamodbav:"deny_reason_ciphertext,omitempty"`

	// Folded serverless session bindings & delivery/timer state.
	HostConnID        string `dynamodbav:"host_conn_id,omitempty"`
	HostNonce         []byte `dynamodbav:"host_nonce,omitempty"`
	AppConnID         string `dynamodbav:"app_conn_id,omitempty"`
	AppAttempt        uint32 `dynamodbav:"app_attempt,omitempty"`
	AttemptLeaseUntil int64  `dynamodbav:"attempt_lease_until,omitempty"`

	MacNotifiedAt   int64 `dynamodbav:"mac_notified_at,omitempty"`
	MacAcked        bool  `dynamodbav:"mac_acked,omitempty"`
	MobileEscalated bool  `dynamodbav:"mobile_escalated,omitempty"`
	MacGraceUntil   int64 `dynamodbav:"mac_grace_until,omitempty"`
	APNsRetryAt     int64 `dynamodbav:"apns_retry_at,omitempty"`
	ScheduledFireAt int64 `dynamodbav:"scheduled_fire_at,omitempty"`
}

type ddbWSConnItem struct {
	PK         string `dynamodbav:"pk"`
	SK         string `dynamodbav:"sk"`
	EntityType string `dynamodbav:"entity_type"`
	ConnID     string `dynamodbav:"conn_id"`
	Role       string `dynamodbav:"role"`
	UserID     string `dynamodbav:"user_id"`
	DeviceID   string `dynamodbav:"device_id,omitempty"`
	HostID     string `dynamodbav:"host_id,omitempty"`
	RequestID  string `dynamodbav:"request_id,omitempty"`
	Attempt    uint32 `dynamodbav:"attempt,omitempty"`
	TTL        int64  `dynamodbav:"ttl"`
}

type ddbWSMacItem struct {
	PK             string `dynamodbav:"pk"`
	SK             string `dynamodbav:"sk"`
	EntityType     string `dynamodbav:"entity_type"`
	UserID         string `dynamodbav:"user_id"`
	DeviceID       string `dynamodbav:"device_id"`
	ConnID         string `dynamodbav:"conn_id"`
	PresenceStatus int32  `dynamodbav:"presence_status"`
	TTL            int64  `dynamodbav:"ttl"`
}

type ddbAPNsJWTItem struct {
	PK         string `dynamodbav:"pk"`
	SK         string `dynamodbav:"sk"`
	EntityType string `dynamodbav:"entity_type"`
	JWT        string `dynamodbav:"jwt"`
	IssuedAt   int64  `dynamodbav:"issued_at"`
	IssuedAtNS int64  `dynamodbav:"issued_at_ns"`
	TTL        int64  `dynamodbav:"ttl"`
}

func userPK(userID string) string         { return "USER#" + userID }
func accountSK() string                   { return "ACCOUNT" }
func appleSubPK(sub string) string        { return "APPLE_SUB#" + sub }
func origTxPK(txID string) string         { return "ORIG_TX#" + txID }
func chainSK(txID string) string          { return "CHAIN#" + txID }
func notifPK(uuid string) string          { return "NOTIF#" + uuid }
func tokenPK(tokHex string) string        { return "TOKEN#" + tokHex }
func deviceSK(deviceID string) string     { return "DEVICE#" + deviceID }
func hostSK(hostID string) string         { return "HOST#" + hostID }
func activeRequestSK(reqID string) string { return "SACTREQ#" + reqID }
func wsConnPK(connID string) string       { return "WSCONN#" + connID }
func wsMacSK(deviceID, connID string) string {
	return "WSMAC#" + deviceID + "#" + connID
}
func wsMacDevicePrefix(deviceID string) string { return "WSMAC#" + deviceID + "#" }
func apnsJWTPK() string                        { return "SYSTEM#APNS_JWT" }
func pairingPK(lookupID string) string         { return "PAIRING#" + lookupID }
func requestPK(requestID string) string        { return "REQ#" + requestID }
func metaSK() string                           { return "META" }
func userAllReqsPK(uid string) string          { return "USER#" + uid + "#REQS" }
func deviceGSI2PK(devID string) string         { return "DEVICE#" + devID }

func ddbKey(pk, sk string) map[string]types.AttributeValue {
	return map[string]types.AttributeValue{
		"pk": &types.AttributeValueMemberS{Value: pk},
		"sk": &types.AttributeValueMemberS{Value: sk},
	}
}

func timeToSecNS(t time.Time) (int64, int64) {
	if t.IsZero() {
		return 0, 0
	}
	return t.Unix(), t.UnixNano()
}

func secNSToTime(sec, ns int64) time.Time {
	if sec == 0 && ns == 0 {
		return time.Time{}
	}
	if ns != 0 {
		return time.Unix(0, ns).UTC()
	}
	return time.Unix(sec, 0).UTC()
}

func isConditionFailed(err error) bool {
	var ccfe *types.ConditionalCheckFailedException
	return errors.As(err, &ccfe)
}

func isTransactionCanceled(err error) (*types.TransactionCanceledException, bool) {
	var tce *types.TransactionCanceledException
	if errors.As(err, &tce) {
		return tce, true
	}
	return nil, false
}

func reasonIsConditionFailed(tce *types.TransactionCanceledException, idx int) bool {
	if tce == nil || idx < 0 || idx >= len(tce.CancellationReasons) {
		return false
	}
	return aws.ToString(tce.CancellationReasons[idx].Code) == "ConditionalCheckFailed"
}

func (s *DynamoDBStore) getAccountItem(ctx context.Context, userID string) (*ddbAccountItem, error) {
	out, err := s.client.GetItem(ctx, &dynamodb.GetItemInput{
		TableName:      &s.tableName,
		Key:            ddbKey(userPK(userID), accountSK()),
		ConsistentRead: aws.Bool(true),
	})
	if err != nil {
		return nil, err
	}
	if len(out.Item) == 0 {
		return nil, ErrNotFound
	}
	var item ddbAccountItem
	if err := attributevalue.UnmarshalMap(out.Item, &item); err != nil {
		return nil, err
	}
	return &item, nil
}

func (item *ddbAccountItem) toAccountRecord() *AccountRecord {
	return &AccountRecord{
		UserID:                item.UserID,
		AppleSubject:          item.AppleSubject,
		KeyID:                 item.KeyID,
		OriginalTransactionID: item.OriginalTxID,
		EntitledUntil:         secNSToTime(item.EntitledUntil, item.EntitledUntilNS),
		LastRequeryAt:         secNSToTime(item.LastRequeryAt, item.LastRequeryAtNS),
		LastRequeriedUntil:    item.LastRequeriedUntil,
		CreatedAt:             secNSToTime(item.CreatedAt, item.CreatedAtNS),
	}
}

func (item *ddbDeviceItem) toStoredDevice() *StoredDevice {
	var apnsUpdatedAt time.Time
	if item.APNsUpdatedAtMS > 0 {
		apnsUpdatedAt = time.UnixMilli(item.APNsUpdatedAtMS).UTC()
	}
	return &StoredDevice{
		ID:             item.DeviceID,
		UserID:         item.UserID,
		Name:           item.Name,
		Platform:       pb.DevicePlatform(item.Platform),
		APNSToken:      item.APNSToken,
		APNsGeneration: item.APNsGeneration,
		APNsUpdatedAt:  apnsUpdatedAt,
		CreatedAt:      secNSToTime(item.CreatedAt, item.CreatedAtNS),
	}
}

func (item *ddbHostItem) toStoredHost() *StoredHost {
	return &StoredHost{
		ID:        item.HostID,
		UserID:    item.UserID,
		Name:      item.Name,
		CreatedAt: secNSToTime(item.CreatedAt, item.CreatedAtNS),
	}
}

func (item *ddbOrigTxItem) toEntitlementChain() *EntitlementChain {
	return &EntitlementChain{
		OriginalTransactionID: item.OriginalTxID,
		OwnerUserID:           item.UserID,
		EntitledUntil:         secNSToTime(item.EntitledUntil, item.EntitledUntilNS),
		Revoked:               item.Revoked,
		LastSignedDate:        secNSToTime(item.LastSignedDate, item.LastSignedDateNS),
		LastRequeriedUntil:    item.LastRequeriedUntil,
		LastRequeryAt:         secNSToTime(item.LastRequeryAt, item.LastRequeryAtNS),
		RequeryClaimVersion:   item.RequeryClaimVersion,
	}
}

func chainToDDBItem(ch *EntitlementChain) ddbOrigTxItem {
	euSec, euNS := timeToSecNS(ch.EntitledUntil)
	sdSec, sdNS := timeToSecNS(ch.LastSignedDate)
	lraSec, lraNS := timeToSecNS(ch.LastRequeryAt)
	return ddbOrigTxItem{
		PK:                  origTxPK(ch.OriginalTransactionID),
		SK:                  metaSK(),
		GSI1PK:              userPK(ch.OwnerUserID),
		GSI1SK:              origTxPK(ch.OriginalTransactionID),
		EntityType:          ddbEntityOrigTx,
		OriginalTxID:        ch.OriginalTransactionID,
		UserID:              ch.OwnerUserID,
		EntitledUntil:       euSec,
		EntitledUntilNS:     euNS,
		Revoked:             ch.Revoked,
		LastSignedDate:      sdSec,
		LastSignedDateNS:    sdNS,
		LastRequeriedUntil:  ch.LastRequeriedUntil,
		LastRequeryAt:       lraSec,
		LastRequeryAtNS:     lraNS,
		RequeryClaimVersion: ch.RequeryClaimVersion,
	}
}

func (s *DynamoDBStore) getOrigTxItem(ctx context.Context, originalTxID string) (*ddbOrigTxItem, error) {
	out, err := s.client.GetItem(ctx, &dynamodb.GetItemInput{
		TableName:      &s.tableName,
		Key:            ddbKey(origTxPK(originalTxID), metaSK()),
		ConsistentRead: aws.Bool(true),
	})
	if err != nil {
		return nil, err
	}
	if len(out.Item) == 0 {
		return nil, nil
	}
	var item ddbOrigTxItem
	if err := attributevalue.UnmarshalMap(out.Item, &item); err != nil {
		return nil, err
	}
	return &item, nil
}

func (item *ddbPairingItem) toPairingSession() *PairingSession {
	return &PairingSession{
		LookupID:         item.LookupID,
		HostEphemeralPub: bytes.Clone(item.HostEphemeralPub),
		PubMAC:           bytes.Clone(item.PubMAC),
		HostName:         item.HostName,
		PollTokenHash:    bytes.Clone(item.PollTokenHash),
		ExpiresAt:        secNSToTime(item.ExpiresAt, item.ExpiresAtNS),
		Approved:         item.Approved,
		HostID:           item.HostID,
		HPKEEnc:          bytes.Clone(item.HPKEEnc),
		HPKECiphertext:   bytes.Clone(item.HPKECiphertext),
	}
}

func requestToDDBItem(rec *pb.AuthRequestRecord) *ddbRequestItem {
	item := &ddbRequestItem{
		PK:             requestPK(rec.Id),
		SK:             metaSK(),
		GSI3PK:         userAllReqsPK(rec.UserId),
		GSI3SK:         requestPK(rec.Id),
		EntityType:     ddbEntityRequest,
		RelayMode:      ddbRelayModeServerless,
		ID:             rec.Id,
		UserID:         rec.UserId,
		HostID:         rec.HostId,
		State:          int32(rec.State),
		CreatedAt:      rec.CreatedAt,
		TriggerAt:      rec.TriggerAt,
		EscalateAt:     rec.EscalateAt,
		ExpiresAt:      rec.ExpiresAt,
		TTL:            rec.ExpiresAt + requestTTLGraceSeconds,
		ActiveDeviceID: rec.ActiveDeviceId,
		Attempt:        rec.Attempt,
		SnoozeUntil:    rec.SnoozeUntil,
	}
	if rec.Payload != nil {
		item.PayloadPresent = true
		item.PayloadVersion = rec.Payload.Version
		item.PayloadSalt = bytes.Clone(rec.Payload.Salt)
		item.PayloadCiphertext = bytes.Clone(rec.Payload.Ciphertext)
	}
	if rec.DenyReason != nil {
		item.DenyReasonPresent = true
		item.DenyReasonVersion = rec.DenyReason.Version
		item.DenyReasonSalt = bytes.Clone(rec.DenyReason.Salt)
		item.DenyReasonCiphertext = bytes.Clone(rec.DenyReason.Ciphertext)
	}
	return item
}

func (item *ddbRequestItem) toRequestMeta() *RequestMeta {
	return &RequestMeta{
		Record:            item.toAuthRequestRecord(),
		HostConnID:        item.HostConnID,
		HostNonce:         bytes.Clone(item.HostNonce),
		AppConnID:         item.AppConnID,
		AppAttempt:        item.AppAttempt,
		AttemptLeaseUntil: item.AttemptLeaseUntil,
		MacNotifiedAt:     item.MacNotifiedAt,
		MacAcked:          item.MacAcked,
		MobileEscalated:   item.MobileEscalated,
		MacGraceUntil:     item.MacGraceUntil,
		APNsRetryAt:       item.APNsRetryAt,
		ScheduledFireAt:   item.ScheduledFireAt,
	}
}

func (item *ddbRequestItem) toAuthRequestRecord() *pb.AuthRequestRecord {
	rec := &pb.AuthRequestRecord{
		Id:         item.ID,
		UserId:     item.UserID,
		HostId:     item.HostID,
		State:      pb.RequestState(item.State),
		CreatedAt:  item.CreatedAt,
		TriggerAt:  item.TriggerAt,
		EscalateAt: item.EscalateAt,
		ExpiresAt:  item.ExpiresAt,
		Attempt:    item.Attempt,
	}
	if item.ActiveDeviceID != nil {
		v := *item.ActiveDeviceID
		rec.ActiveDeviceId = &v
	}
	if item.SnoozeUntil != nil {
		v := *item.SnoozeUntil
		rec.SnoozeUntil = &v
	}
	if item.PayloadPresent {
		rec.Payload = &pb.SealedEnvelope{
			Version:    item.PayloadVersion,
			Salt:       bytes.Clone(item.PayloadSalt),
			Ciphertext: bytes.Clone(item.PayloadCiphertext),
		}
	}
	if item.DenyReasonPresent {
		rec.DenyReason = &pb.SealedEnvelope{
			Version:    item.DenyReasonVersion,
			Salt:       bytes.Clone(item.DenyReasonSalt),
			Ciphertext: bytes.Clone(item.DenyReasonCiphertext),
		}
	}
	return rec
}

func (s *DynamoDBStore) getRequestItem(ctx context.Context, requestID string) (*ddbRequestItem, error) {
	out, err := s.client.GetItem(ctx, &dynamodb.GetItemInput{
		TableName:      &s.tableName,
		Key:            ddbKey(requestPK(requestID), metaSK()),
		ConsistentRead: aws.Bool(true),
	})
	if err != nil {
		return nil, err
	}
	if len(out.Item) == 0 {
		return nil, ErrNotFound
	}
	var item ddbRequestItem
	if err := attributevalue.UnmarshalMap(out.Item, &item); err != nil {
		return nil, err
	}
	if item.RelayMode != ddbRelayModeServerless {
		return nil, ErrNotFound
	}
	return &item, nil
}

func accountVersionCondition(curVer int64) string {
	if curVer == 0 {
		return "attribute_exists(pk) AND (attribute_not_exists(entitlement_version) OR entitlement_version = :curVer)"
	}
	return "attribute_exists(pk) AND entitlement_version = :curVer"
}

func (s *DynamoDBStore) EnsureAccount(ctx context.Context, userID string, entitledUntil time.Time, now time.Time) error {
	euSec, euNS := timeToSecNS(entitledUntil)
	nowSec, nowNS := timeToSecNS(now)

	for attempt := 0; attempt < 5; attempt++ {
		existing, err := s.getAccountItem(ctx, userID)
		if errors.Is(err, ErrNotFound) {
			item := ddbAccountItem{
				PK:                 userPK(userID),
				SK:                 accountSK(),
				EntityType:         ddbEntityAccount,
				UserID:             userID,
				EntitledUntil:      euSec,
				EntitledUntilNS:    euNS,
				EntitlementVersion: 1,
				CreatedAt:          nowSec,
				CreatedAtNS:        nowNS,
			}
			av, err := attributevalue.MarshalMap(item)
			if err != nil {
				return err
			}
			_, err = s.client.PutItem(ctx, &dynamodb.PutItemInput{
				TableName:           &s.tableName,
				Item:                av,
				ConditionExpression: aws.String("attribute_not_exists(pk)"),
			})
			if err == nil {
				return nil
			}
			if isConditionFailed(err) {
				continue
			}
			return err
		}
		if err != nil {
			return err
		}

		existingUntil := secNSToTime(existing.EntitledUntil, existing.EntitledUntilNS)
		lastRequeried := existing.LastRequeriedUntil
		lastRequeryAt := existing.LastRequeryAt
		lastRequeryAtNS := existing.LastRequeryAtNS
		if !existingUntil.Equal(entitledUntil) {
			lastRequeried = 0
			lastRequeryAt = 0
			lastRequeryAtNS = 0
		}
		_, err = s.client.UpdateItem(ctx, &dynamodb.UpdateItemInput{
			TableName:           &s.tableName,
			Key:                 ddbKey(userPK(userID), accountSK()),
			UpdateExpression:    aws.String("SET entitled_until = :eu, entitled_until_ns = :euns, last_requeried_until = :lru, last_requery_at = :lra, last_requery_at_ns = :lrans, entitlement_version = :nextVer"),
			ConditionExpression: aws.String(accountVersionCondition(existing.EntitlementVersion)),
			ExpressionAttributeValues: map[string]types.AttributeValue{
				":eu":      &types.AttributeValueMemberN{Value: strconv.FormatInt(euSec, 10)},
				":euns":    &types.AttributeValueMemberN{Value: strconv.FormatInt(euNS, 10)},
				":lru":     &types.AttributeValueMemberN{Value: strconv.FormatInt(lastRequeried, 10)},
				":lra":     &types.AttributeValueMemberN{Value: strconv.FormatInt(lastRequeryAt, 10)},
				":lrans":   &types.AttributeValueMemberN{Value: strconv.FormatInt(lastRequeryAtNS, 10)},
				":curVer":  &types.AttributeValueMemberN{Value: strconv.FormatInt(existing.EntitlementVersion, 10)},
				":nextVer": &types.AttributeValueMemberN{Value: strconv.FormatInt(existing.EntitlementVersion+1, 10)},
			},
		})
		if err == nil {
			return nil
		}
		if isConditionFailed(err) {
			continue
		}
		return err
	}
	return ErrConflict
}

func (s *DynamoDBStore) GetAccount(ctx context.Context, userID string) (*AccountRecord, error) {
	item, err := s.getAccountItem(ctx, userID)
	if err != nil {
		return nil, err
	}
	return item.toAccountRecord(), nil
}

func (s *DynamoDBStore) GetAccountAppleSubject(ctx context.Context, userID string) (string, error) {
	item, err := s.getAccountItem(ctx, userID)
	if err != nil {
		return "", err
	}
	return item.AppleSubject, nil
}

func (s *DynamoDBStore) SetAccountEntitlement(ctx context.Context, userID string, entitledUntil time.Time) error {
	euSec, euNS := timeToSecNS(entitledUntil)
	for attempt := 0; attempt < 5; attempt++ {
		existing, err := s.getAccountItem(ctx, userID)
		if err != nil {
			return err
		}
		existingUntil := secNSToTime(existing.EntitledUntil, existing.EntitledUntilNS)
		lastRequeried := existing.LastRequeriedUntil
		lastRequeryAt := existing.LastRequeryAt
		lastRequeryAtNS := existing.LastRequeryAtNS
		if !existingUntil.Equal(entitledUntil) {
			lastRequeried = 0
			lastRequeryAt = 0
			lastRequeryAtNS = 0
		}
		_, err = s.client.UpdateItem(ctx, &dynamodb.UpdateItemInput{
			TableName:           &s.tableName,
			Key:                 ddbKey(userPK(userID), accountSK()),
			UpdateExpression:    aws.String("SET entitled_until = :eu, entitled_until_ns = :euns, last_requeried_until = :lru, last_requery_at = :lra, last_requery_at_ns = :lrans, entitlement_version = :nextVer"),
			ConditionExpression: aws.String(accountVersionCondition(existing.EntitlementVersion)),
			ExpressionAttributeValues: map[string]types.AttributeValue{
				":eu":      &types.AttributeValueMemberN{Value: strconv.FormatInt(euSec, 10)},
				":euns":    &types.AttributeValueMemberN{Value: strconv.FormatInt(euNS, 10)},
				":lru":     &types.AttributeValueMemberN{Value: strconv.FormatInt(lastRequeried, 10)},
				":lra":     &types.AttributeValueMemberN{Value: strconv.FormatInt(lastRequeryAt, 10)},
				":lrans":   &types.AttributeValueMemberN{Value: strconv.FormatInt(lastRequeryAtNS, 10)},
				":curVer":  &types.AttributeValueMemberN{Value: strconv.FormatInt(existing.EntitlementVersion, 10)},
				":nextVer": &types.AttributeValueMemberN{Value: strconv.FormatInt(existing.EntitlementVersion+1, 10)},
			},
		})
		if err == nil {
			return nil
		}
		if isConditionFailed(err) {
			continue
		}
		return err
	}
	return ErrConflict
}

func (s *DynamoDBStore) RegisterAccountKey(ctx context.Context, userID, keyID string) (string, bool, error) {
	out, err := s.client.UpdateItem(ctx, &dynamodb.UpdateItemInput{
		TableName:           &s.tableName,
		Key:                 ddbKey(userPK(userID), accountSK()),
		UpdateExpression:    aws.String("SET key_id = :kid"),
		ConditionExpression: aws.String("attribute_exists(pk) AND (attribute_not_exists(key_id) OR key_id = :empty OR key_id = :kid)"),
		ExpressionAttributeValues: map[string]types.AttributeValue{
			":kid":   &types.AttributeValueMemberS{Value: keyID},
			":empty": &types.AttributeValueMemberS{Value: ""},
		},
		ReturnValues: types.ReturnValueAllOld,
	})
	if err == nil {
		var oldItem ddbAccountItem
		if len(out.Attributes) > 0 {
			if unmarshalErr := attributevalue.UnmarshalMap(out.Attributes, &oldItem); unmarshalErr != nil {
				return "", false, unmarshalErr
			}
		}
		created := oldItem.KeyID == ""
		return keyID, created, nil
	}
	if !isConditionFailed(err) {
		return "", false, err
	}

	existing, getErr := s.getAccountItem(ctx, userID)
	if getErr != nil {
		return "", false, getErr
	}
	if existing.KeyID == keyID {
		return existing.KeyID, false, nil
	}
	return existing.KeyID, false, ErrConflict
}

func (s *DynamoDBStore) DeleteAccount(ctx context.Context, userID string) error {
	// 1. Query all items under USER#<userID> with ConsistentRead (ACCOUNT, DEVICE#*, HOST#*, CHAIN#*, ACTREQ#*).
	userItems, err := s.queryAll(ctx, &dynamodb.QueryInput{
		TableName:              &s.tableName,
		KeyConditionExpression: aws.String("pk = :pk"),
		ConsistentRead:         aws.Bool(true),
		ExpressionAttributeValues: map[string]types.AttributeValue{
			":pk": &types.AttributeValueMemberS{Value: userPK(userID)},
		},
	})
	if err != nil {
		return err
	}

	// 2. Query GSI1 (TOKEN#* and ORIG_TX#*) and GSI3 (REQ#*).
	gsi1Items, err := s.queryAll(ctx, &dynamodb.QueryInput{
		TableName:              &s.tableName,
		IndexName:              aws.String(ddbGSI1Name),
		KeyConditionExpression: aws.String("gsi1_pk = :gpk"),
		ExpressionAttributeValues: map[string]types.AttributeValue{
			":gpk": &types.AttributeValueMemberS{Value: userPK(userID)},
		},
	})
	if err != nil {
		return err
	}

	reqItems, err := s.queryAll(ctx, &dynamodb.QueryInput{
		TableName:              &s.tableName,
		IndexName:              aws.String(ddbGSI3Name),
		KeyConditionExpression: aws.String("gsi3_pk = :gpk"),
		ExpressionAttributeValues: map[string]types.AttributeValue{
			":gpk": &types.AttributeValueMemberS{Value: userAllReqsPK(userID)},
		},
	})
	if err != nil {
		return err
	}

	var acct *ddbAccountItem
	for _, raw := range userItems {
		if attrString(raw["sk"]) == accountSK() && attrString(raw["entity_type"]) == ddbEntityAccount {
			var parsed ddbAccountItem
			if err := attributevalue.UnmarshalMap(raw, &parsed); err != nil {
				return err
			}
			acct = &parsed
			break
		}
	}

	if acct == nil && len(userItems) == 0 && len(gsi1Items) == 0 && len(reqItems) == 0 {
		return ErrNotFound
	}

	// Delete ACCOUNT and APPLE_SUB atomically FIRST so LookupToken immediately rejects all
	// tokens for this user and no stale APPLE_SUB mapping is left behind if deletion fails transiently.
	if acct != nil {
		if acct.AppleSubject != "" {
			_, delErr := s.client.TransactWriteItems(ctx, &dynamodb.TransactWriteItemsInput{
				TransactItems: []types.TransactWriteItem{
					{
						Delete: &types.Delete{
							TableName:           &s.tableName,
							Key:                 ddbKey(userPK(userID), accountSK()),
							ConditionExpression: aws.String("attribute_exists(pk)"),
						},
					},
					{
						Delete: &types.Delete{
							TableName:           &s.tableName,
							Key:                 ddbKey(appleSubPK(acct.AppleSubject), metaSK()),
							ConditionExpression: aws.String("user_id = :uid"),
							ExpressionAttributeValues: map[string]types.AttributeValue{
								":uid": &types.AttributeValueMemberS{Value: userID},
							},
						},
					},
				},
			})
			if delErr != nil {
				tce, ok := isTransactionCanceled(delErr)
				if !ok {
					return delErr
				}
				if reasonIsConditionFailed(tce, 1) && !reasonIsConditionFailed(tce, 0) {
					if _, acctDelErr := s.client.DeleteItem(ctx, &dynamodb.DeleteItemInput{
						TableName:           &s.tableName,
						Key:                 ddbKey(userPK(userID), accountSK()),
						ConditionExpression: aws.String("attribute_exists(pk)"),
					}); acctDelErr != nil && !isConditionFailed(acctDelErr) {
						return acctDelErr
					}
				} else if !reasonIsConditionFailed(tce, 0) {
					return delErr
				}
			}
		} else {
			if _, delErr := s.client.DeleteItem(ctx, &dynamodb.DeleteItemInput{
				TableName:           &s.tableName,
				Key:                 ddbKey(userPK(userID), accountSK()),
				ConditionExpression: aws.String("attribute_exists(pk)"),
			}); delErr != nil && !isConditionFailed(delErr) {
				return delErr
			}
		}
	}

	origTxIDs := make(map[string]struct{})
	reqIDs := make(map[string]struct{})
	seenKeys := make(map[string]struct{})
	var toDelete []map[string]types.AttributeValue
	addDeleteKey := func(pk, sk string) {
		ck := pk + "\x00" + sk
		if _, exists := seenKeys[ck]; exists {
			return
		}
		seenKeys[ck] = struct{}{}
		toDelete = append(toDelete, ddbKey(pk, sk))
	}

	for _, raw := range userItems {
		pk := attrString(raw["pk"])
		sk := attrString(raw["sk"])
		if sk == accountSK() {
			continue
		}
		switch attrString(raw["entity_type"]) {
		case ddbEntityUserChain:
			if txID := attrString(raw["original_tx_id"]); txID != "" {
				origTxIDs[txID] = struct{}{}
			}
		case ddbEntityActiveReq:
			if ptrUID := attrString(raw["user_id"]); ptrUID == "" || ptrUID == userID {
				reqID := attrString(raw["request_id"])
				if reqID == "" {
					reqID = strings.TrimPrefix(strings.TrimPrefix(sk, "SACTREQ#"), "ACTREQ#")
				}
				if reqID != "" {
					reqIDs[reqID] = struct{}{}
				}
			}
		}
		addDeleteKey(pk, sk)
	}

	for _, raw := range gsi1Items {
		entity := attrString(raw["entity_type"])
		if entity == ddbEntityOrigTx {
			if uid := attrString(raw["user_id"]); uid == "" || uid == userID {
				if txID := attrString(raw["original_tx_id"]); txID != "" {
					origTxIDs[txID] = struct{}{}
				}
			}
			continue
		}
		if uid := attrString(raw["user_id"]); uid == "" || uid == userID {
			addDeleteKey(attrString(raw["pk"]), attrString(raw["sk"]))
		}
	}

	for _, raw := range reqItems {
		if uid := attrString(raw["user_id"]); uid == "" || uid == userID {
			reqID := attrString(raw["id"])
			if reqID == "" {
				reqID = strings.TrimPrefix(attrString(raw["pk"]), "REQ#")
			}
			if reqID != "" {
				reqIDs[reqID] = struct{}{}
			}
		}
	}

	for txID := range origTxIDs {
		_, delErr := s.client.DeleteItem(ctx, &dynamodb.DeleteItemInput{
			TableName:           &s.tableName,
			Key:                 ddbKey(origTxPK(txID), metaSK()),
			ConditionExpression: aws.String("user_id = :uid"),
			ExpressionAttributeValues: map[string]types.AttributeValue{
				":uid": &types.AttributeValueMemberS{Value: userID},
			},
		})
		if delErr != nil && !isConditionFailed(delErr) {
			return delErr
		}
	}

	for reqID := range reqIDs {
		_, delErr := s.client.DeleteItem(ctx, &dynamodb.DeleteItemInput{
			TableName:           &s.tableName,
			Key:                 ddbKey(requestPK(reqID), metaSK()),
			ConditionExpression: aws.String("user_id = :uid"),
			ExpressionAttributeValues: map[string]types.AttributeValue{
				":uid": &types.AttributeValueMemberS{Value: userID},
			},
		})
		if delErr != nil && !isConditionFailed(delErr) {
			return delErr
		}
	}

	return s.batchDeleteKeys(ctx, toDelete)
}

func (s *DynamoDBStore) SignInWithApple(
	ctx context.Context,
	appleSubject, deviceName string,
	platform pb.DevicePlatform,
	token string,
	tokenHash []byte,
	now time.Time,
) (string, *pb.DeviceRecord, string, *pb.EntitlementStatus, error) {
	if strings.TrimSpace(appleSubject) == "" || strings.TrimSpace(deviceName) == "" || token == "" || len(tokenHash) == 0 {
		return "", nil, "", nil, ErrInvalidState
	}

	// Check token collision BEFORE creating any account/subject records.
	tokHex := tokenKey(tokenHash)
	tokCheck, err := s.client.GetItem(ctx, &dynamodb.GetItemInput{
		TableName:      &s.tableName,
		Key:            ddbKey(tokenPK(tokHex), metaSK()),
		ConsistentRead: aws.Bool(true),
	})
	if err != nil {
		return "", nil, "", nil, err
	}
	if len(tokCheck.Item) > 0 {
		return "", nil, "", nil, ErrConflict
	}

	var userID string
	var staleSubUserID string
	var acct *ddbAccountItem

	subOut, err := s.client.GetItem(ctx, &dynamodb.GetItemInput{
		TableName:      &s.tableName,
		Key:            ddbKey(appleSubPK(appleSubject), metaSK()),
		ConsistentRead: aws.Bool(true),
	})
	if err != nil {
		return "", nil, "", nil, err
	}
	if len(subOut.Item) > 0 {
		var subItem ddbAppleSubItem
		if err := attributevalue.UnmarshalMap(subOut.Item, &subItem); err != nil {
			return "", nil, "", nil, err
		}
		userID = subItem.UserID
		acct, err = s.getAccountItem(ctx, userID)
		if err != nil && !errors.Is(err, ErrNotFound) {
			return "", nil, "", nil, err
		}
		if acct == nil {
			staleSubUserID = userID
			userID = ""
		}
	}

	nowSec, nowNS := timeToSecNS(now)
	if userID == "" || acct == nil {
		for attempt := 0; attempt < 5; attempt++ {
			candidate, err := newUUIDv4()
			if err != nil {
				return "", nil, "", nil, err
			}
			if candidate == staleSubUserID {
				continue
			}
			devID, err := randomID("dev")
			if err != nil {
				return "", nil, "", nil, err
			}
			subAV, err := attributevalue.MarshalMap(ddbAppleSubItem{
				PK:           appleSubPK(appleSubject),
				SK:           metaSK(),
				EntityType:   ddbEntityAppleSub,
				AppleSubject: appleSubject,
				UserID:       candidate,
			})
			if err != nil {
				return "", nil, "", nil, err
			}
			acctStruct := ddbAccountItem{
				PK:                 userPK(candidate),
				SK:                 accountSK(),
				EntityType:         ddbEntityAccount,
				UserID:             candidate,
				AppleSubject:       appleSubject,
				EntitlementVersion: 1,
				CreatedAt:          nowSec,
				CreatedAtNS:        nowNS,
			}
			acctAV, err := attributevalue.MarshalMap(acctStruct)
			if err != nil {
				return "", nil, "", nil, err
			}
			devAV, err := attributevalue.MarshalMap(ddbDeviceItem{
				PK:          userPK(candidate),
				SK:          deviceSK(devID),
				GSI2PK:      deviceGSI2PK(devID),
				GSI2SK:      userPK(candidate),
				EntityType:  ddbEntityDevice,
				DeviceID:    devID,
				UserID:      candidate,
				Name:        deviceName,
				Platform:    int32(platform),
				TokenHash:   bytes.Clone(tokenHash),
				CreatedAt:   nowSec,
				CreatedAtNS: nowNS,
			})
			if err != nil {
				return "", nil, "", nil, err
			}
			tokAV, err := attributevalue.MarshalMap(ddbTokenItem{
				PK:         tokenPK(tokHex),
				SK:         metaSK(),
				GSI1PK:     userPK(candidate),
				GSI1SK:     tokenPK(tokHex),
				EntityType: ddbEntityToken,
				TokenHash:  tokHex,
				Kind:       int(PrincipalDevice),
				UserID:     candidate,
				DeviceID:   devID,
				Platform:   int32(platform),
			})
			if err != nil {
				return "", nil, "", nil, err
			}

			subPut := &types.Put{
				TableName:           &s.tableName,
				Item:                subAV,
				ConditionExpression: aws.String("attribute_not_exists(pk)"),
			}
			if staleSubUserID != "" {
				subPut.ConditionExpression = aws.String("attribute_not_exists(pk) OR user_id = :staleUID")
				subPut.ExpressionAttributeValues = map[string]types.AttributeValue{
					":staleUID": &types.AttributeValueMemberS{Value: staleSubUserID},
				}
			}

			txItems := []types.TransactWriteItem{
				{Put: subPut},
				{
					Put: &types.Put{
						TableName:           &s.tableName,
						Item:                acctAV,
						ConditionExpression: aws.String("attribute_not_exists(pk)"),
					},
				},
				{
					Put: &types.Put{
						TableName:           &s.tableName,
						Item:                devAV,
						ConditionExpression: aws.String("attribute_not_exists(pk)"),
					},
				},
				{
					Put: &types.Put{
						TableName:           &s.tableName,
						Item:                tokAV,
						ConditionExpression: aws.String("attribute_not_exists(pk)"),
					},
				},
			}
			if staleSubUserID != "" {
				txItems = append(txItems, types.TransactWriteItem{
					ConditionCheck: &types.ConditionCheck{
						TableName:           &s.tableName,
						Key:                 ddbKey(userPK(staleSubUserID), accountSK()),
						ConditionExpression: aws.String("attribute_not_exists(pk)"),
					},
				})
			}

			_, err = s.client.TransactWriteItems(ctx, &dynamodb.TransactWriteItemsInput{
				TransactItems: txItems,
			})
			if err == nil {
				devRec := &pb.DeviceRecord{
					Id:        devID,
					Name:      deviceName,
					Platform:  platform,
					CreatedAt: nowSec,
				}
				return candidate, devRec, token, entitlementStatus(time.Time{}, now), nil
			}
			tce, ok := isTransactionCanceled(err)
			if !ok {
				return "", nil, "", nil, err
			}
			if reasonIsConditionFailed(tce, 3) {
				return "", nil, "", nil, ErrConflict
			}
			if reasonIsConditionFailed(tce, 0) || (staleSubUserID != "" && reasonIsConditionFailed(tce, 4)) {
				// Concurrent first sign-in or repair updated the canonical apple_subject mapping.
				subOut, getErr := s.client.GetItem(ctx, &dynamodb.GetItemInput{
					TableName:      &s.tableName,
					Key:            ddbKey(appleSubPK(appleSubject), metaSK()),
					ConsistentRead: aws.Bool(true),
				})
				if getErr != nil {
					return "", nil, "", nil, getErr
				}
				if len(subOut.Item) > 0 {
					var subItem ddbAppleSubItem
					if unmarshalErr := attributevalue.UnmarshalMap(subOut.Item, &subItem); unmarshalErr != nil {
						return "", nil, "", nil, unmarshalErr
					}
					userID = subItem.UserID
					acct, getErr = s.getAccountItem(ctx, userID)
					if getErr == nil {
						break
					}
					if !errors.Is(getErr, ErrNotFound) {
						return "", nil, "", nil, getErr
					}
					staleSubUserID = userID
					userID = ""
				} else {
					staleSubUserID = ""
				}
				continue
			}
			if reasonIsConditionFailed(tce, 1) || reasonIsConditionFailed(tce, 2) {
				continue
			}
			return "", nil, "", nil, err
		}
		if userID == "" || acct == nil {
			return "", nil, "", nil, ErrConflict
		}
	}

	for attempt := 0; attempt < 5; attempt++ {
		devID, err := randomID("dev")
		if err != nil {
			return "", nil, "", nil, err
		}
		devItem := ddbDeviceItem{
			PK:          userPK(userID),
			SK:          deviceSK(devID),
			GSI2PK:      deviceGSI2PK(devID),
			GSI2SK:      userPK(userID),
			EntityType:  ddbEntityDevice,
			DeviceID:    devID,
			UserID:      userID,
			Name:        deviceName,
			Platform:    int32(platform),
			TokenHash:   bytes.Clone(tokenHash),
			CreatedAt:   nowSec,
			CreatedAtNS: nowNS,
		}
		devAV, err := attributevalue.MarshalMap(devItem)
		if err != nil {
			return "", nil, "", nil, err
		}
		tokAV, err := attributevalue.MarshalMap(ddbTokenItem{
			PK:         tokenPK(tokHex),
			SK:         metaSK(),
			GSI1PK:     userPK(userID),
			GSI1SK:     tokenPK(tokHex),
			EntityType: ddbEntityToken,
			TokenHash:  tokHex,
			Kind:       int(PrincipalDevice),
			UserID:     userID,
			DeviceID:   devID,
			Platform:   int32(platform),
		})
		if err != nil {
			return "", nil, "", nil, err
		}

		_, err = s.client.TransactWriteItems(ctx, &dynamodb.TransactWriteItemsInput{
			TransactItems: []types.TransactWriteItem{
				{
					ConditionCheck: &types.ConditionCheck{
						TableName:           &s.tableName,
						Key:                 ddbKey(userPK(userID), accountSK()),
						ConditionExpression: aws.String("attribute_exists(pk)"),
					},
				},
				{
					Put: &types.Put{
						TableName:           &s.tableName,
						Item:                devAV,
						ConditionExpression: aws.String("attribute_not_exists(pk)"),
					},
				},
				{
					Put: &types.Put{
						TableName:           &s.tableName,
						Item:                tokAV,
						ConditionExpression: aws.String("attribute_not_exists(pk)"),
					},
				},
			},
		})
		if err == nil {
			devRec := &pb.DeviceRecord{
				Id:        devID,
				Name:      deviceName,
				Platform:  platform,
				CreatedAt: nowSec,
			}
			ent := entitlementStatus(secNSToTime(acct.EntitledUntil, acct.EntitledUntilNS), now)
			return userID, devRec, token, ent, nil
		}
		tce, ok := isTransactionCanceled(err)
		if !ok {
			return "", nil, "", nil, err
		}
		if reasonIsConditionFailed(tce, 0) {
			return "", nil, "", nil, ErrNotFound
		}
		if reasonIsConditionFailed(tce, 2) {
			return "", nil, "", nil, ErrConflict
		}
		if reasonIsConditionFailed(tce, 1) {
			continue
		}
		return "", nil, "", nil, err
	}
	return "", nil, "", nil, ErrConflict
}

func (s *DynamoDBStore) listUserChains(ctx context.Context, userID string) ([]*EntitlementChain, error) {
	items, err := s.queryAll(ctx, &dynamodb.QueryInput{
		TableName:              &s.tableName,
		KeyConditionExpression: aws.String("pk = :pk AND begins_with(sk, :prefix)"),
		ConsistentRead:         aws.Bool(true),
		ExpressionAttributeValues: map[string]types.AttributeValue{
			":pk":     &types.AttributeValueMemberS{Value: userPK(userID)},
			":prefix": &types.AttributeValueMemberS{Value: "CHAIN#"},
		},
	})
	if err != nil {
		return nil, err
	}
	if len(items) == 0 {
		return nil, nil
	}
	keys := make([]map[string]types.AttributeValue, 0, len(items))
	for _, raw := range items {
		txID := attrString(raw["original_tx_id"])
		if txID == "" {
			txID = strings.TrimPrefix(attrString(raw["sk"]), "CHAIN#")
		}
		if txID != "" {
			keys = append(keys, ddbKey(origTxPK(txID), metaSK()))
		}
	}
	rawChains, err := s.batchGetConsistent(ctx, keys)
	if err != nil {
		return nil, err
	}
	chains := make([]*EntitlementChain, 0, len(rawChains))
	for _, raw := range rawChains {
		var txItem ddbOrigTxItem
		if err := attributevalue.UnmarshalMap(raw, &txItem); err != nil {
			return nil, err
		}
		if txItem.UserID == userID {
			chains = append(chains, txItem.toEntitlementChain())
		}
	}
	return chains, nil
}

func mergeUpdatedChain(chains []*EntitlementChain, updated *EntitlementChain) []*EntitlementChain {
	out := make([]*EntitlementChain, 0, len(chains)+1)
	replaced := false
	for _, ch := range chains {
		if ch != nil && ch.OriginalTransactionID == updated.OriginalTransactionID {
			out = append(out, updated)
			replaced = true
		} else if ch != nil {
			out = append(out, ch)
		}
	}
	if !replaced {
		out = append(out, updated)
	}
	return out
}

func buildAccountRecomputeUpdate(
	tableName string,
	acct *ddbAccountItem,
	bestTxID string,
	bestUntil time.Time,
	chainLRU int64,
) types.TransactWriteItem {
	newSec, newNS := timeToSecNS(bestUntil)
	newLRU := acct.LastRequeriedUntil
	newRequeryAt := acct.LastRequeryAt
	newRequeryAtNS := acct.LastRequeryAtNS
	if bestUntil.Unix() != acct.EntitledUntil {
		newLRU = chainLRU
		newRequeryAt = 0
		newRequeryAtNS = 0
	}

	exprVals := map[string]types.AttributeValue{
		":eu":      &types.AttributeValueMemberN{Value: strconv.FormatInt(newSec, 10)},
		":euns":    &types.AttributeValueMemberN{Value: strconv.FormatInt(newNS, 10)},
		":lru":     &types.AttributeValueMemberN{Value: strconv.FormatInt(newLRU, 10)},
		":lra":     &types.AttributeValueMemberN{Value: strconv.FormatInt(newRequeryAt, 10)},
		":lrans":   &types.AttributeValueMemberN{Value: strconv.FormatInt(newRequeryAtNS, 10)},
		":curVer":  &types.AttributeValueMemberN{Value: strconv.FormatInt(acct.EntitlementVersion, 10)},
		":nextVer": &types.AttributeValueMemberN{Value: strconv.FormatInt(acct.EntitlementVersion+1, 10)},
	}
	updateExpr := "SET entitled_until = :eu, entitled_until_ns = :euns, last_requeried_until = :lru, last_requery_at = :lra, last_requery_at_ns = :lrans, entitlement_version = :nextVer"
	if bestTxID != "" {
		updateExpr += ", original_tx_id = :txid"
		exprVals[":txid"] = &types.AttributeValueMemberS{Value: bestTxID}
	} else {
		updateExpr += " REMOVE original_tx_id"
	}

	return types.TransactWriteItem{
		Update: &types.Update{
			TableName:                 &tableName,
			Key:                       ddbKey(userPK(acct.UserID), accountSK()),
			UpdateExpression:          aws.String(updateExpr),
			ConditionExpression:       aws.String(accountVersionCondition(acct.EntitlementVersion)),
			ExpressionAttributeValues: exprVals,
		},
	}
}

func requeryClaimVersionCondition(ver uint64) string {
	if ver == 0 {
		return "(attribute_not_exists(requery_claim_version) OR requery_claim_version = :curClaimVer)"
	}
	return "requery_claim_version = :curClaimVer"
}

func apnsGenCondition(gen uint64) string {
	if gen == 0 {
		return "(attribute_not_exists(apns_gen) OR apns_gen = :curGen)"
	}
	return "apns_gen = :curGen"
}

func (s *DynamoDBStore) VerifyOrRestoreEntitlement(
	ctx context.Context,
	userID, originalTxID, appAccountToken string,
	entitledUntil time.Time,
	revoked bool,
	signedDate time.Time,
	allowTransfer bool,
	now time.Time,
) (*pb.EntitlementStatus, error) {
	originalTxID = strings.TrimSpace(originalTxID)
	if originalTxID == "" {
		return nil, ErrInvalidState
	}
	appAccountToken = strings.TrimSpace(appAccountToken)

	for attempt := 0; attempt < 5; attempt++ {
		acct, err := s.getAccountItem(ctx, userID)
		if err != nil {
			return nil, err
		}

		existingItem, err := s.getOrigTxItem(ctx, originalTxID)
		if err != nil {
			return nil, err
		}
		var existingChain *EntitlementChain
		bound := existingItem != nil
		boundUserID := ""
		if bound {
			existingChain = existingItem.toEntitlementChain()
			boundUserID = existingItem.UserID
		}

		if !allowTransfer {
			if bound && boundUserID != userID {
				return nil, ErrConflict
			}
			if !bound || boundUserID != userID {
				if appAccountToken == "" {
					return nil, ErrInvalidState
				}
				if !strings.EqualFold(appAccountToken, userID) {
					return nil, ErrConflict
				}
			}
		}

		updatedChain, changed := applyChainEntitlementUpdate(existingChain, userID, originalTxID, entitledUntil, revoked, signedDate, true, now)
		if !changed {
			if bound && boundUserID != userID {
				return nil, ErrConflict
			}
			return entitlementStatus(secNSToTime(acct.EntitledUntil, acct.EntitledUntilNS), now), nil
		}

		userChains, err := s.listUserChains(ctx, userID)
		if err != nil {
			return nil, err
		}
		mergedChains := mergeUpdatedChain(userChains, updatedChain)
		bestTxID, bestUntil, chainLRU := recomputeEntitlementFromChains(mergedChains, acct.OriginalTxID)

		txAV, err := attributevalue.MarshalMap(chainToDDBItem(updatedChain))
		if err != nil {
			return nil, err
		}
		userChainAV, err := attributevalue.MarshalMap(ddbUserChainItem{
			PK:           userPK(userID),
			SK:           chainSK(originalTxID),
			EntityType:   ddbEntityUserChain,
			UserID:       userID,
			OriginalTxID: originalTxID,
		})
		if err != nil {
			return nil, err
		}

		var txItems []types.TransactWriteItem
		if !bound {
			txItems = append(txItems, types.TransactWriteItem{
				Put: &types.Put{
					TableName:           &s.tableName,
					Item:                txAV,
					ConditionExpression: aws.String("attribute_not_exists(pk)"),
				},
			})
		} else {
			txItems = append(txItems, types.TransactWriteItem{
				Put: &types.Put{
					TableName:           &s.tableName,
					Item:                txAV,
					ConditionExpression: aws.String("attribute_exists(pk) AND user_id = :curUID AND last_signed_date_ns = :curSDNS AND revoked = :curRev AND entitled_until_ns = :curEUNS AND " + requeryClaimVersionCondition(existingItem.RequeryClaimVersion)),
					ExpressionAttributeValues: map[string]types.AttributeValue{
						":curUID":      &types.AttributeValueMemberS{Value: boundUserID},
						":curSDNS":     &types.AttributeValueMemberN{Value: strconv.FormatInt(existingItem.LastSignedDateNS, 10)},
						":curRev":      &types.AttributeValueMemberBOOL{Value: existingItem.Revoked},
						":curEUNS":     &types.AttributeValueMemberN{Value: strconv.FormatInt(existingItem.EntitledUntilNS, 10)},
						":curClaimVer": &types.AttributeValueMemberN{Value: strconv.FormatUint(existingItem.RequeryClaimVersion, 10)},
					},
				},
			})
		}

		txItems = append(txItems, types.TransactWriteItem{
			Put: &types.Put{
				TableName: &s.tableName,
				Item:      userChainAV,
			},
		})

		if bound && boundUserID != userID {
			txItems = append(txItems, types.TransactWriteItem{
				Delete: &types.Delete{
					TableName: &s.tableName,
					Key:       ddbKey(userPK(boundUserID), chainSK(originalTxID)),
				},
			})
			priorAcct, priorErr := s.getAccountItem(ctx, boundUserID)
			if priorErr != nil && !errors.Is(priorErr, ErrNotFound) {
				return nil, priorErr
			}
			if priorAcct != nil {
				priorChains, err := s.listUserChains(ctx, boundUserID)
				if err != nil {
					return nil, err
				}
				remaining := make([]*EntitlementChain, 0, len(priorChains))
				for _, ch := range priorChains {
					if ch != nil && ch.OriginalTransactionID != originalTxID {
						remaining = append(remaining, ch)
					}
				}
				priorBestTx, priorBestUntil, priorLRU := recomputeEntitlementFromChains(remaining, priorAcct.OriginalTxID)
				txItems = append(txItems, buildAccountRecomputeUpdate(s.tableName, priorAcct, priorBestTx, priorBestUntil, priorLRU))
			}
		}

		txItems = append(txItems, buildAccountRecomputeUpdate(s.tableName, acct, bestTxID, bestUntil, chainLRU))

		_, err = s.client.TransactWriteItems(ctx, &dynamodb.TransactWriteItemsInput{
			TransactItems: txItems,
		})
		if err == nil {
			return entitlementStatus(bestUntil, now), nil
		}
		if _, ok := isTransactionCanceled(err); ok {
			continue
		}
		return nil, err
	}
	return nil, ErrConflict
}

func (s *DynamoDBStore) GetEntitlementChain(ctx context.Context, originalTxID string) (*EntitlementChain, error) {
	originalTxID = strings.TrimSpace(originalTxID)
	if originalTxID == "" {
		return nil, ErrNotFound
	}
	item, err := s.getOrigTxItem(ctx, originalTxID)
	if err != nil {
		return nil, err
	}
	if item == nil {
		return nil, ErrNotFound
	}
	return item.toEntitlementChain(), nil
}

func (s *DynamoDBStore) ListUserEntitlementChains(ctx context.Context, userID string) ([]*EntitlementChain, error) {
	if _, err := s.getAccountItem(ctx, userID); err != nil {
		return nil, err
	}
	chains, err := s.listUserChains(ctx, userID)
	if err != nil {
		return nil, err
	}
	sort.Slice(chains, func(i, j int) bool {
		if !chains[i].EntitledUntil.Equal(chains[j].EntitledUntil) {
			return chains[i].EntitledUntil.After(chains[j].EntitledUntil)
		}
		return chains[i].OriginalTransactionID < chains[j].OriginalTransactionID
	})
	return chains, nil
}

func (s *DynamoDBStore) GetEntitlementStatus(ctx context.Context, userID string, now time.Time) (*pb.EntitlementStatus, error) {
	acct, err := s.getAccountItem(ctx, userID)
	if err != nil {
		return nil, err
	}
	return entitlementStatus(secNSToTime(acct.EntitledUntil, acct.EntitledUntilNS), now), nil
}

func (s *DynamoDBStore) GetUserOriginalTransactionID(ctx context.Context, userID string) (string, error) {
	acct, err := s.getAccountItem(ctx, userID)
	if err != nil {
		return "", err
	}
	chains, err := s.listUserChains(ctx, userID)
	if err != nil {
		return "", err
	}
	if len(chains) > 0 {
		bestTxID, _, _ := recomputeEntitlementFromChains(chains, acct.OriginalTxID)
		return bestTxID, nil
	}
	return acct.OriginalTxID, nil
}

func (s *DynamoDBStore) TryClaimEntitlementRequery(ctx context.Context, userID, originalTxID string, expiredUntil time.Time, now time.Time) (uint64, bool, error) {
	originalTxID = strings.TrimSpace(originalTxID)
	if strings.TrimSpace(userID) == "" || originalTxID == "" {
		return 0, false, ErrInvalidState
	}
	if _, err := s.getAccountItem(ctx, userID); err != nil {
		return 0, false, err
	}
	expiredUnix := expiredUntil.Unix()
	if expiredUnix <= 0 {
		return 0, false, nil
	}
	origTx, err := s.getOrigTxItem(ctx, originalTxID)
	if err != nil {
		return 0, false, err
	}
	if origTx == nil || origTx.UserID != userID || origTx.Revoked {
		return 0, false, nil
	}
	if origTx.EntitledUntil != expiredUnix || origTx.EntitledUntilNS > now.UnixNano() {
		return 0, false, nil
	}
	if origTx.LastRequeriedUntil == expiredUnix {
		return 0, false, nil
	}
	nowSec, nowNS := timeToSecNS(now)
	cutoffNS := now.Add(-entitlementRequeryRetryBackoff).UnixNano()
	if origTx.LastRequeryAtNS > cutoffNS {
		return 0, false, nil
	}

	nextClaimVer := origTx.RequeryClaimVersion + 1
	condExpr := "attribute_exists(pk) AND user_id = :uid AND revoked = :false" +
		" AND entitled_until = :expUnix AND entitled_until_ns <= :nowNS AND last_requeried_until <> :expUnix" +
		" AND (attribute_not_exists(last_requery_at_ns) OR last_requery_at_ns = :zero OR last_requery_at_ns <= :cutoffNS)" +
		" AND " + requeryClaimVersionCondition(origTx.RequeryClaimVersion)
	_, err = s.client.UpdateItem(ctx, &dynamodb.UpdateItemInput{
		TableName:           &s.tableName,
		Key:                 ddbKey(origTxPK(originalTxID), metaSK()),
		UpdateExpression:    aws.String("SET last_requeried_until = :expUnix, last_requery_at = :nowSec, last_requery_at_ns = :nowNS, requery_claim_version = :nextVer"),
		ConditionExpression: aws.String(condExpr),
		ExpressionAttributeValues: map[string]types.AttributeValue{
			":uid":         &types.AttributeValueMemberS{Value: userID},
			":false":       &types.AttributeValueMemberBOOL{Value: false},
			":expUnix":     &types.AttributeValueMemberN{Value: strconv.FormatInt(expiredUnix, 10)},
			":nowSec":      &types.AttributeValueMemberN{Value: strconv.FormatInt(nowSec, 10)},
			":nowNS":       &types.AttributeValueMemberN{Value: strconv.FormatInt(nowNS, 10)},
			":cutoffNS":    &types.AttributeValueMemberN{Value: strconv.FormatInt(cutoffNS, 10)},
			":zero":        &types.AttributeValueMemberN{Value: "0"},
			":curClaimVer": &types.AttributeValueMemberN{Value: strconv.FormatUint(origTx.RequeryClaimVersion, 10)},
			":nextVer":     &types.AttributeValueMemberN{Value: strconv.FormatUint(nextClaimVer, 10)},
		},
	})
	if err == nil {
		return nextClaimVer, true, nil
	}
	if isConditionFailed(err) {
		return 0, false, nil
	}
	return 0, false, err
}

func (s *DynamoDBStore) ReleaseEntitlementRequeryClaim(ctx context.Context, userID, originalTxID string, expiredUntil time.Time, claimVersion uint64, now time.Time) error {
	originalTxID = strings.TrimSpace(originalTxID)
	if _, err := s.getAccountItem(ctx, userID); err != nil {
		return err
	}
	expiredUnix := expiredUntil.Unix()
	if originalTxID == "" || claimVersion == 0 || expiredUnix <= 0 {
		return nil
	}
	origTx, err := s.getOrigTxItem(ctx, originalTxID)
	if err != nil {
		return err
	}
	if origTx == nil || origTx.UserID != userID || origTx.EntitledUntil != expiredUnix || origTx.LastRequeriedUntil != expiredUnix || origTx.RequeryClaimVersion != claimVersion {
		return nil
	}
	nowSec, nowNS := timeToSecNS(now)
	_, err = s.client.UpdateItem(ctx, &dynamodb.UpdateItemInput{
		TableName:           &s.tableName,
		Key:                 ddbKey(origTxPK(originalTxID), metaSK()),
		UpdateExpression:    aws.String("SET last_requeried_until = :zero, last_requery_at = :nowSec, last_requery_at_ns = :nowNS, requery_claim_version = :nextVer"),
		ConditionExpression: aws.String("attribute_exists(pk) AND user_id = :uid AND entitled_until = :expUnix AND last_requeried_until = :expUnix AND requery_claim_version = :claimVer"),
		ExpressionAttributeValues: map[string]types.AttributeValue{
			":zero":     &types.AttributeValueMemberN{Value: "0"},
			":uid":      &types.AttributeValueMemberS{Value: userID},
			":expUnix":  &types.AttributeValueMemberN{Value: strconv.FormatInt(expiredUnix, 10)},
			":nowSec":   &types.AttributeValueMemberN{Value: strconv.FormatInt(nowSec, 10)},
			":nowNS":    &types.AttributeValueMemberN{Value: strconv.FormatInt(nowNS, 10)},
			":claimVer": &types.AttributeValueMemberN{Value: strconv.FormatUint(claimVersion, 10)},
			":nextVer":  &types.AttributeValueMemberN{Value: strconv.FormatUint(claimVersion+1, 10)},
		},
	})
	if err == nil || isConditionFailed(err) {
		return nil
	}
	return err
}

func (s *DynamoDBStore) ApplyEntitlementUpdate(
	ctx context.Context,
	userID, originalTxID string,
	entitledUntil time.Time,
	revoked bool,
	signedDate time.Time,
	claimVersion uint64,
	notificationUUID string,
	now time.Time,
) (*pb.EntitlementStatus, error) {
	originalTxID = strings.TrimSpace(originalTxID)
	if originalTxID == "" {
		return nil, ErrInvalidState
	}
	notificationUUID = strings.TrimSpace(notificationUUID)
	resolveOwner := userID == ""

	for attempt := 0; attempt < 5; attempt++ {
		existingItem, err := s.getOrigTxItem(ctx, originalTxID)
		if err != nil {
			return nil, err
		}

		targetUserID := userID
		if resolveOwner {
			if existingItem == nil {
				return nil, ErrNotFound
			}
			targetUserID = existingItem.UserID
		} else if existingItem != nil && existingItem.UserID != targetUserID {
			return nil, ErrConflict
		}

		acct, err := s.getAccountItem(ctx, targetUserID)
		if err != nil {
			return nil, err
		}

		if claimVersion > 0 {
			if existingItem == nil || existingItem.RequeryClaimVersion != claimVersion {
				return nil, ErrConflict
			}
		}

		var existingChain *EntitlementChain
		if existingItem != nil {
			existingChain = existingItem.toEntitlementChain()
		}

		updatedChain, changed := applyChainEntitlementUpdate(existingChain, targetUserID, originalTxID, entitledUntil, revoked, signedDate, false, now)
		if !changed {
			return entitlementStatus(secNSToTime(acct.EntitledUntil, acct.EntitledUntilNS), now), nil
		}
		if claimVersion > 0 && existingItem != nil && updatedChain.RequeryClaimVersion == existingItem.RequeryClaimVersion {
			updatedChain.RequeryClaimVersion++
		}

		userChains, err := s.listUserChains(ctx, targetUserID)
		if err != nil {
			return nil, err
		}
		mergedChains := mergeUpdatedChain(userChains, updatedChain)
		bestTxID, bestUntil, chainLRU := recomputeEntitlementFromChains(mergedChains, acct.OriginalTxID)

		txAV, err := attributevalue.MarshalMap(chainToDDBItem(updatedChain))
		if err != nil {
			return nil, err
		}
		userChainAV, err := attributevalue.MarshalMap(ddbUserChainItem{
			PK:           userPK(targetUserID),
			SK:           chainSK(originalTxID),
			EntityType:   ddbEntityUserChain,
			UserID:       targetUserID,
			OriginalTxID: originalTxID,
		})
		if err != nil {
			return nil, err
		}

		var txItems []types.TransactWriteItem
		if existingItem == nil {
			txItems = append(txItems, types.TransactWriteItem{
				Put: &types.Put{
					TableName:           &s.tableName,
					Item:                txAV,
					ConditionExpression: aws.String("attribute_not_exists(pk)"),
				},
			})
		} else {
			condExpr := "attribute_exists(pk) AND user_id = :curUID AND last_signed_date_ns = :curSDNS AND revoked = :curRev AND entitled_until_ns = :curEUNS AND " + requeryClaimVersionCondition(existingItem.RequeryClaimVersion)
			txItems = append(txItems, types.TransactWriteItem{
				Put: &types.Put{
					TableName:           &s.tableName,
					Item:                txAV,
					ConditionExpression: aws.String(condExpr),
					ExpressionAttributeValues: map[string]types.AttributeValue{
						":curUID":      &types.AttributeValueMemberS{Value: targetUserID},
						":curSDNS":     &types.AttributeValueMemberN{Value: strconv.FormatInt(existingItem.LastSignedDateNS, 10)},
						":curRev":      &types.AttributeValueMemberBOOL{Value: existingItem.Revoked},
						":curEUNS":     &types.AttributeValueMemberN{Value: strconv.FormatInt(existingItem.EntitledUntilNS, 10)},
						":curClaimVer": &types.AttributeValueMemberN{Value: strconv.FormatUint(existingItem.RequeryClaimVersion, 10)},
					},
				},
			})
		}
		txItems = append(txItems,
			types.TransactWriteItem{
				Put: &types.Put{
					TableName: &s.tableName,
					Item:      userChainAV,
				},
			},
			buildAccountRecomputeUpdate(s.tableName, acct, bestTxID, bestUntil, chainLRU),
		)

		notifIdx := -1
		if notificationUUID != "" {
			notifAV, err := attributevalue.MarshalMap(ddbNotifItem{
				PK:               notifPK(notificationUUID),
				SK:               metaSK(),
				EntityType:       ddbEntityNotif,
				NotificationUUID: notificationUUID,
				TTL:              now.Add(7 * 24 * time.Hour).Unix(),
			})
			if err != nil {
				return nil, err
			}
			notifIdx = len(txItems)
			txItems = append(txItems, types.TransactWriteItem{
				Put: &types.Put{
					TableName:           &s.tableName,
					Item:                notifAV,
					ConditionExpression: aws.String("attribute_not_exists(pk)"),
				},
			})
		}

		_, err = s.client.TransactWriteItems(ctx, &dynamodb.TransactWriteItemsInput{
			TransactItems: txItems,
		})
		if err == nil {
			return entitlementStatus(bestUntil, now), nil
		}
		if tce, ok := isTransactionCanceled(err); ok {
			if notifIdx >= 0 && reasonIsConditionFailed(tce, notifIdx) {
				ownerUID := targetUserID
				if resolveOwner {
					if curTx, txErr := s.getOrigTxItem(ctx, originalTxID); txErr == nil && curTx != nil {
						ownerUID = curTx.UserID
					}
				}
				if curAcct, acctErr := s.getAccountItem(ctx, ownerUID); acctErr == nil {
					return entitlementStatus(secNSToTime(curAcct.EntitledUntil, curAcct.EntitledUntilNS), now), nil
				}
				return entitlementStatus(secNSToTime(acct.EntitledUntil, acct.EntitledUntilNS), now), nil
			}
			if claimVersion > 0 && reasonIsConditionFailed(tce, 0) {
				curTx, getErr := s.getOrigTxItem(ctx, originalTxID)
				if getErr != nil {
					return nil, getErr
				}
				if curTx == nil || curTx.UserID != targetUserID || curTx.RequeryClaimVersion != claimVersion {
					return nil, ErrConflict
				}
			}
			continue
		}
		return nil, err
	}
	return nil, ErrConflict
}

func (s *DynamoDBStore) CreateUserSession(ctx context.Context, userID string, tokenHash []byte) error {
	tokHex := tokenKey(tokenHash)
	tokAV, err := attributevalue.MarshalMap(ddbTokenItem{
		PK:         tokenPK(tokHex),
		SK:         metaSK(),
		GSI1PK:     userPK(userID),
		GSI1SK:     tokenPK(tokHex),
		EntityType: ddbEntityToken,
		TokenHash:  tokHex,
		Kind:       int(PrincipalUser),
		UserID:     userID,
	})
	if err != nil {
		return err
	}

	_, err = s.client.TransactWriteItems(ctx, &dynamodb.TransactWriteItemsInput{
		TransactItems: []types.TransactWriteItem{
			{
				ConditionCheck: &types.ConditionCheck{
					TableName:           &s.tableName,
					Key:                 ddbKey(userPK(userID), accountSK()),
					ConditionExpression: aws.String("attribute_exists(pk)"),
				},
			},
			{
				Put: &types.Put{
					TableName:           &s.tableName,
					Item:                tokAV,
					ConditionExpression: aws.String("attribute_not_exists(pk)"),
				},
			},
		},
	})
	if err == nil {
		return nil
	}
	if tce, ok := isTransactionCanceled(err); ok {
		if reasonIsConditionFailed(tce, 0) {
			return ErrNotFound
		}
		if reasonIsConditionFailed(tce, 1) {
			return ErrConflict
		}
	}
	return err
}

func (s *DynamoDBStore) LookupToken(ctx context.Context, tokenHash []byte) (*AuthPrincipal, error) {
	tokHex := tokenKey(tokenHash)
	out, err := s.client.GetItem(ctx, &dynamodb.GetItemInput{
		TableName:      &s.tableName,
		Key:            ddbKey(tokenPK(tokHex), metaSK()),
		ConsistentRead: aws.Bool(true),
	})
	if err != nil {
		return nil, err
	}
	if len(out.Item) == 0 {
		return nil, ErrUnauthorized
	}
	var item ddbTokenItem
	if err := attributevalue.UnmarshalMap(out.Item, &item); err != nil {
		return nil, err
	}

	checkKeys := []map[string]types.AttributeValue{
		ddbKey(userPK(item.UserID), accountSK()),
	}
	switch PrincipalKind(item.Kind) {
	case PrincipalUser:
	case PrincipalDevice:
		if item.DeviceID == "" {
			return nil, ErrUnauthorized
		}
		checkKeys = append(checkKeys, ddbKey(userPK(item.UserID), deviceSK(item.DeviceID)))
	case PrincipalHost:
		if item.HostID == "" {
			return nil, ErrUnauthorized
		}
		checkKeys = append(checkKeys, ddbKey(userPK(item.UserID), hostSK(item.HostID)))
	default:
		return nil, ErrUnauthorized
	}

	found, err := s.batchGetConsistent(ctx, checkKeys)
	if err != nil {
		return nil, err
	}
	if len(found) != len(checkKeys) {
		return nil, ErrUnauthorized
	}

	switch PrincipalKind(item.Kind) {
	case PrincipalDevice:
		var devFound bool
		for _, raw := range found {
			if attrString(raw["sk"]) == deviceSK(item.DeviceID) {
				var devItem ddbDeviceItem
				if err := attributevalue.UnmarshalMap(raw, &devItem); err != nil {
					return nil, err
				}
				if len(devItem.TokenHash) == 0 || subtle.ConstantTimeCompare(devItem.TokenHash, tokenHash) != 1 {
					return nil, ErrUnauthorized
				}
				devFound = true
				break
			}
		}
		if !devFound {
			return nil, ErrUnauthorized
		}
	case PrincipalHost:
		var hostFound bool
		for _, raw := range found {
			if attrString(raw["sk"]) == hostSK(item.HostID) {
				var hostItem ddbHostItem
				if err := attributevalue.UnmarshalMap(raw, &hostItem); err != nil {
					return nil, err
				}
				if len(hostItem.TokenHash) == 0 || subtle.ConstantTimeCompare(hostItem.TokenHash, tokenHash) != 1 {
					return nil, ErrUnauthorized
				}
				hostFound = true
				break
			}
		}
		if !hostFound {
			return nil, ErrUnauthorized
		}
	}

	return &AuthPrincipal{
		Kind:     PrincipalKind(item.Kind),
		UserID:   item.UserID,
		DeviceID: item.DeviceID,
		HostID:   item.HostID,
		Platform: pb.DevicePlatform(item.Platform),
	}, nil
}

func (s *DynamoDBStore) CreateDevice(ctx context.Context, dev *StoredDevice, tokenHash []byte) error {
	createdSec, createdNS := timeToSecNS(dev.CreatedAt)
	tokHex := tokenKey(tokenHash)

	apnsGen := dev.APNsGeneration
	var apnsUpdatedAtMS int64
	if dev.APNSToken != "" {
		if apnsGen == 0 {
			apnsGen = 1
		}
		updatedAt := dev.APNsUpdatedAt
		if updatedAt.IsZero() {
			if !dev.CreatedAt.IsZero() {
				updatedAt = dev.CreatedAt
			} else {
				updatedAt = time.Now().UTC()
			}
		}
		apnsUpdatedAtMS = updatedAt.UnixMilli()
	} else if !dev.APNsUpdatedAt.IsZero() {
		apnsUpdatedAtMS = dev.APNsUpdatedAt.UnixMilli()
	}

	devAV, err := attributevalue.MarshalMap(ddbDeviceItem{
		PK:              userPK(dev.UserID),
		SK:              deviceSK(dev.ID),
		GSI2PK:          deviceGSI2PK(dev.ID),
		GSI2SK:          userPK(dev.UserID),
		EntityType:      ddbEntityDevice,
		DeviceID:        dev.ID,
		UserID:          dev.UserID,
		Name:            dev.Name,
		Platform:        int32(dev.Platform),
		APNSToken:       dev.APNSToken,
		APNsGeneration:  apnsGen,
		APNsUpdatedAtMS: apnsUpdatedAtMS,
		TokenHash:       bytes.Clone(tokenHash),
		CreatedAt:       createdSec,
		CreatedAtNS:     createdNS,
	})
	if err != nil {
		return err
	}
	tokAV, err := attributevalue.MarshalMap(ddbTokenItem{
		PK:         tokenPK(tokHex),
		SK:         metaSK(),
		GSI1PK:     userPK(dev.UserID),
		GSI1SK:     tokenPK(tokHex),
		EntityType: ddbEntityToken,
		TokenHash:  tokHex,
		Kind:       int(PrincipalDevice),
		UserID:     dev.UserID,
		DeviceID:   dev.ID,
		Platform:   int32(dev.Platform),
	})
	if err != nil {
		return err
	}

	for attempt := 0; attempt < 5; attempt++ {
		var clearDeviceIDs []string
		if dev.APNSToken != "" {
			existingDevs, _, err := s.ListDevicesAndHosts(ctx, dev.UserID)
			if err != nil {
				return err
			}
			for _, d := range existingDevs {
				if d.APNSToken == dev.APNSToken {
					clearDeviceIDs = append(clearDeviceIDs, d.ID)
				}
			}
		}

		txItems := []types.TransactWriteItem{
			{
				ConditionCheck: &types.ConditionCheck{
					TableName:           &s.tableName,
					Key:                 ddbKey(userPK(dev.UserID), accountSK()),
					ConditionExpression: aws.String("attribute_exists(pk)"),
				},
			},
			{
				Put: &types.Put{
					TableName:           &s.tableName,
					Item:                devAV,
					ConditionExpression: aws.String("attribute_not_exists(pk)"),
				},
			},
			{
				Put: &types.Put{
					TableName:           &s.tableName,
					Item:                tokAV,
					ConditionExpression: aws.String("attribute_not_exists(pk)"),
				},
			},
		}
		for _, oldID := range clearDeviceIDs {
			txItems = append(txItems, types.TransactWriteItem{
				Update: &types.Update{
					TableName:           &s.tableName,
					Key:                 ddbKey(userPK(dev.UserID), deviceSK(oldID)),
					UpdateExpression:    aws.String("REMOVE apns_token"),
					ConditionExpression: aws.String("attribute_exists(pk) AND apns_token = :oldToken"),
					ExpressionAttributeValues: map[string]types.AttributeValue{
						":oldToken": &types.AttributeValueMemberS{Value: dev.APNSToken},
					},
				},
			})
		}

		_, err = s.client.TransactWriteItems(ctx, &dynamodb.TransactWriteItemsInput{
			TransactItems: txItems,
		})
		if err == nil {
			return nil
		}
		tce, ok := isTransactionCanceled(err)
		if !ok {
			return err
		}
		if reasonIsConditionFailed(tce, 0) {
			return ErrNotFound
		}
		if reasonIsConditionFailed(tce, 1) || reasonIsConditionFailed(tce, 2) {
			return ErrConflict
		}
		// Duplicate APNs token changed concurrently; re-query and retry.
	}
	return ErrConflict
}

func (s *DynamoDBStore) UpdateDeviceAPNsToken(ctx context.Context, userID, deviceID, apnsToken string, now time.Time) error {
	if strings.TrimSpace(apnsToken) == "" {
		return ErrInvalidState
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	updatedAtMS := now.UnixMilli()
	for attempt := 0; attempt < 5; attempt++ {
		if _, err := s.getAccountItem(ctx, userID); err != nil {
			return err
		}
		devs, _, err := s.ListDevicesAndHosts(ctx, userID)
		if err != nil {
			return err
		}
		var targetDev *StoredDevice
		var clearIDs []string
		for _, d := range devs {
			if d.ID == deviceID {
				targetDev = d
			} else if d.APNSToken == apnsToken {
				clearIDs = append(clearIDs, d.ID)
			}
		}
		if targetDev == nil {
			return ErrNotFound
		}
		nextGen := targetDev.APNsGeneration + 1

		txItems := []types.TransactWriteItem{
			{
				Update: &types.Update{
					TableName:           &s.tableName,
					Key:                 ddbKey(userPK(userID), deviceSK(deviceID)),
					UpdateExpression:    aws.String("SET apns_token = :tok, apns_gen = :nextGen, apns_updated_at_ms = :updatedMS"),
					ConditionExpression: aws.String("attribute_exists(pk) AND " + apnsGenCondition(targetDev.APNsGeneration)),
					ExpressionAttributeValues: map[string]types.AttributeValue{
						":tok":       &types.AttributeValueMemberS{Value: apnsToken},
						":curGen":    &types.AttributeValueMemberN{Value: strconv.FormatUint(targetDev.APNsGeneration, 10)},
						":nextGen":   &types.AttributeValueMemberN{Value: strconv.FormatUint(nextGen, 10)},
						":updatedMS": &types.AttributeValueMemberN{Value: strconv.FormatInt(updatedAtMS, 10)},
					},
				},
			},
		}
		for _, oldID := range clearIDs {
			txItems = append(txItems, types.TransactWriteItem{
				Update: &types.Update{
					TableName:           &s.tableName,
					Key:                 ddbKey(userPK(userID), deviceSK(oldID)),
					UpdateExpression:    aws.String("REMOVE apns_token"),
					ConditionExpression: aws.String("attribute_exists(pk) AND apns_token = :oldToken"),
					ExpressionAttributeValues: map[string]types.AttributeValue{
						":oldToken": &types.AttributeValueMemberS{Value: apnsToken},
					},
				},
			})
		}

		_, err = s.client.TransactWriteItems(ctx, &dynamodb.TransactWriteItemsInput{
			TransactItems: txItems,
		})
		if err == nil {
			return nil
		}
		tce, ok := isTransactionCanceled(err)
		if !ok {
			return err
		}
		if reasonIsConditionFailed(tce, 0) {
			curOut, getErr := s.client.GetItem(ctx, &dynamodb.GetItemInput{
				TableName:      &s.tableName,
				Key:            ddbKey(userPK(userID), deviceSK(deviceID)),
				ConsistentRead: aws.Bool(true),
			})
			if getErr != nil {
				return getErr
			}
			if len(curOut.Item) == 0 {
				return ErrNotFound
			}
			continue
		}
		// Concurrent APNs token update on duplicate device; retry.
	}
	return ErrConflict
}

func (s *DynamoDBStore) ClearDeviceAPNsToken(ctx context.Context, userID, deviceID, expectedToken string, expectedGen uint64, eventTimestampMs int64) error {
	if strings.TrimSpace(userID) == "" || strings.TrimSpace(deviceID) == "" || strings.TrimSpace(expectedToken) == "" {
		return nil
	}
	condExpr := "attribute_exists(pk) AND entity_type = :device AND user_id = :uid AND apns_token = :expected AND " + apnsGenCondition(expectedGen)
	exprVals := map[string]types.AttributeValue{
		":device":   &types.AttributeValueMemberS{Value: ddbEntityDevice},
		":uid":      &types.AttributeValueMemberS{Value: userID},
		":expected": &types.AttributeValueMemberS{Value: expectedToken},
		":curGen":   &types.AttributeValueMemberN{Value: strconv.FormatUint(expectedGen, 10)},
	}
	if eventTimestampMs > 0 {
		condExpr += " AND (attribute_not_exists(apns_updated_at_ms) OR apns_updated_at_ms <= :eventTS)"
		exprVals[":eventTS"] = &types.AttributeValueMemberN{Value: strconv.FormatInt(eventTimestampMs, 10)}
	}
	_, err := s.client.UpdateItem(ctx, &dynamodb.UpdateItemInput{
		TableName:                 &s.tableName,
		Key:                       ddbKey(userPK(userID), deviceSK(deviceID)),
		UpdateExpression:          aws.String("REMOVE apns_token"),
		ConditionExpression:       aws.String(condExpr),
		ExpressionAttributeValues: exprVals,
	})
	if err != nil && !isConditionFailed(err) {
		return err
	}
	return nil
}

func (s *DynamoDBStore) ListDevicesAndHosts(ctx context.Context, userID string) ([]*StoredDevice, []*StoredHost, error) {
	items, err := s.queryAll(ctx, &dynamodb.QueryInput{
		TableName:              &s.tableName,
		KeyConditionExpression: aws.String("pk = :pk"),
		ConsistentRead:         aws.Bool(true),
		ExpressionAttributeValues: map[string]types.AttributeValue{
			":pk": &types.AttributeValueMemberS{Value: userPK(userID)},
		},
	})
	if err != nil {
		return nil, nil, err
	}

	var devs []*StoredDevice
	var hosts []*StoredHost
	for _, raw := range items {
		switch attrString(raw["entity_type"]) {
		case ddbEntityDevice:
			var item ddbDeviceItem
			if err := attributevalue.UnmarshalMap(raw, &item); err != nil {
				return nil, nil, err
			}
			devs = append(devs, item.toStoredDevice())
		case ddbEntityHost:
			var item ddbHostItem
			if err := attributevalue.UnmarshalMap(raw, &item); err != nil {
				return nil, nil, err
			}
			hosts = append(hosts, item.toStoredHost())
		}
	}
	sort.Slice(devs, func(i, j int) bool { return devs[i].CreatedAt.Before(devs[j].CreatedAt) })
	sort.Slice(hosts, func(i, j int) bool { return hosts[i].CreatedAt.Before(hosts[j].CreatedAt) })
	return devs, hosts, nil
}

func (s *DynamoDBStore) RevokeDeviceOrHost(ctx context.Context, userID, targetID string) (PrincipalKind, error) {
	devOut, err := s.client.GetItem(ctx, &dynamodb.GetItemInput{
		TableName:      &s.tableName,
		Key:            ddbKey(userPK(userID), deviceSK(targetID)),
		ConsistentRead: aws.Bool(true),
	})
	if err != nil {
		return 0, err
	}
	if len(devOut.Item) > 0 {
		if err := s.deletePrincipalAndTokens(ctx, userID, deviceSK(targetID), PrincipalDevice, targetID); err != nil {
			return 0, err
		}
		return PrincipalDevice, nil
	}

	hostOut, err := s.client.GetItem(ctx, &dynamodb.GetItemInput{
		TableName:      &s.tableName,
		Key:            ddbKey(userPK(userID), hostSK(targetID)),
		ConsistentRead: aws.Bool(true),
	})
	if err != nil {
		return 0, err
	}
	if len(hostOut.Item) > 0 {
		if err := s.deletePrincipalAndTokens(ctx, userID, hostSK(targetID), PrincipalHost, targetID); err != nil {
			return 0, err
		}
		return PrincipalHost, nil
	}
	return 0, nil
}

func (s *DynamoDBStore) deletePrincipalAndTokens(ctx context.Context, userID, targetSK string, kind PrincipalKind, targetID string) error {
	// Delete the DEV# or HOST# base item FIRST so LookupToken immediately
	// invalidates all tokens for this principal via its consistent BatchGetItem check.
	if _, err := s.client.DeleteItem(ctx, &dynamodb.DeleteItemInput{
		TableName: &s.tableName,
		Key:       ddbKey(userPK(userID), targetSK),
	}); err != nil {
		return err
	}

	tokItems, err := s.queryAll(ctx, &dynamodb.QueryInput{
		TableName:              &s.tableName,
		IndexName:              aws.String(ddbGSI1Name),
		KeyConditionExpression: aws.String("gsi1_pk = :gpk AND begins_with(gsi1_sk, :prefix)"),
		ExpressionAttributeValues: map[string]types.AttributeValue{
			":gpk":    &types.AttributeValueMemberS{Value: userPK(userID)},
			":prefix": &types.AttributeValueMemberS{Value: "TOKEN#"},
		},
	})
	if err != nil {
		return err
	}
	var tokenKeys []map[string]types.AttributeValue
	for _, raw := range tokItems {
		var tok ddbTokenItem
		if err := attributevalue.UnmarshalMap(raw, &tok); err != nil {
			return err
		}
		if kind == PrincipalDevice && PrincipalKind(tok.Kind) == PrincipalDevice && tok.DeviceID == targetID {
			tokenKeys = append(tokenKeys, ddbKey(tok.PK, tok.SK))
		} else if kind == PrincipalHost && PrincipalKind(tok.Kind) == PrincipalHost && tok.HostID == targetID {
			tokenKeys = append(tokenKeys, ddbKey(tok.PK, tok.SK))
		}
	}
	return s.batchDeleteKeys(ctx, tokenKeys)
}

func (s *DynamoDBStore) IsHostActive(ctx context.Context, userID, hostID string) (bool, error) {
	return s.batchCheckActive(ctx, userID, hostSK(hostID))
}

func (s *DynamoDBStore) IsDeviceActive(ctx context.Context, userID, deviceID string) (bool, error) {
	return s.batchCheckActive(ctx, userID, deviceSK(deviceID))
}

func (s *DynamoDBStore) batchCheckActive(ctx context.Context, userID, sk string) (bool, error) {
	keys := []map[string]types.AttributeValue{
		ddbKey(userPK(userID), accountSK()),
		ddbKey(userPK(userID), sk),
	}
	found, err := s.batchGetConsistent(ctx, keys)
	if err != nil {
		return false, err
	}
	return len(found) == 2, nil
}

func (s *DynamoDBStore) batchGetConsistent(ctx context.Context, keys []map[string]types.AttributeValue) ([]map[string]types.AttributeValue, error) {
	if len(keys) == 0 {
		return nil, nil
	}
	var all []map[string]types.AttributeValue
	for start := 0; start < len(keys); start += 100 {
		end := start + 100
		if end > len(keys) {
			end = len(keys)
		}
		pending := keys[start:end]
		for attempt := 0; len(pending) > 0; attempt++ {
			out, err := s.client.BatchGetItem(ctx, &dynamodb.BatchGetItemInput{
				RequestItems: map[string]types.KeysAndAttributes{
					s.tableName: {
						Keys:           pending,
						ConsistentRead: aws.Bool(true),
					},
				},
			})
			if err != nil {
				return nil, err
			}
			all = append(all, out.Responses[s.tableName]...)
			if len(out.UnprocessedKeys) == 0 || len(out.UnprocessedKeys[s.tableName].Keys) == 0 {
				break
			}
			pending = out.UnprocessedKeys[s.tableName].Keys
			if attempt >= maxBatchAttempts {
				return nil, errors.New("dynamodb BatchGetItem exceeded max unprocessed retries")
			}
			if err := backoffWithJitter(ctx, attempt); err != nil {
				return nil, err
			}
		}
	}
	return all, nil
}

func (s *DynamoDBStore) CreatePairingSession(ctx context.Context, sess *PairingSession) error {
	expSec, expNS := timeToSecNS(sess.ExpiresAt)
	item := ddbPairingItem{
		PK:               pairingPK(sess.LookupID),
		SK:               metaSK(),
		EntityType:       ddbEntityPairing,
		LookupID:         sess.LookupID,
		HostEphemeralPub: bytes.Clone(sess.HostEphemeralPub),
		PubMAC:           bytes.Clone(sess.PubMAC),
		HostName:         sess.HostName,
		PollTokenHash:    bytes.Clone(sess.PollTokenHash),
		ExpiresAt:        expSec,
		ExpiresAtNS:      expNS,
		TTL:              expSec,
		Generation:       1,
		Approved:         sess.Approved,
		HostID:           sess.HostID,
		HPKEEnc:          bytes.Clone(sess.HPKEEnc),
		HPKECiphertext:   bytes.Clone(sess.HPKECiphertext),
	}
	av, err := attributevalue.MarshalMap(item)
	if err != nil {
		return err
	}
	_, err = s.client.PutItem(ctx, &dynamodb.PutItemInput{
		TableName:           &s.tableName,
		Item:                av,
		ConditionExpression: aws.String("attribute_not_exists(pk)"),
	})
	if isConditionFailed(err) {
		return ErrConflict
	}
	return err
}

func (s *DynamoDBStore) getPairingItem(ctx context.Context, lookupID string) (*ddbPairingItem, error) {
	out, err := s.client.GetItem(ctx, &dynamodb.GetItemInput{
		TableName:      &s.tableName,
		Key:            ddbKey(pairingPK(lookupID), metaSK()),
		ConsistentRead: aws.Bool(true),
	})
	if err != nil {
		return nil, err
	}
	if len(out.Item) == 0 {
		return nil, ErrNotFound
	}
	var item ddbPairingItem
	if err := attributevalue.UnmarshalMap(out.Item, &item); err != nil {
		return nil, err
	}
	return &item, nil
}

func pairingGenerationCondition(obsGen int64) string {
	if obsGen == 0 {
		return "(attribute_not_exists(generation) OR generation = :obsGen)"
	}
	return "generation = :obsGen"
}

func (s *DynamoDBStore) deletePairingIfExpired(ctx context.Context, lookupID string, obsExpNS, obsGen int64) error {
	_, err := s.client.DeleteItem(ctx, &dynamodb.DeleteItemInput{
		TableName:           &s.tableName,
		Key:                 ddbKey(pairingPK(lookupID), metaSK()),
		ConditionExpression: aws.String("attribute_exists(pk) AND expires_at_ns = :obsExpNS AND " + pairingGenerationCondition(obsGen)),
		ExpressionAttributeValues: map[string]types.AttributeValue{
			":obsExpNS": &types.AttributeValueMemberN{Value: strconv.FormatInt(obsExpNS, 10)},
			":obsGen":   &types.AttributeValueMemberN{Value: strconv.FormatInt(obsGen, 10)},
		},
	})
	if isConditionFailed(err) {
		return nil
	}
	return err
}

func (s *DynamoDBStore) GetPairingSession(ctx context.Context, lookupID string, now time.Time) (*PairingSession, error) {
	item, err := s.getPairingItem(ctx, lookupID)
	if err != nil {
		return nil, err
	}
	p := item.toPairingSession()
	if !now.Before(p.ExpiresAt) {
		_ = s.deletePairingIfExpired(ctx, lookupID, item.ExpiresAtNS, item.Generation)
		return nil, ErrExpired
	}
	if p.Approved {
		return nil, ErrConflict
	}
	return p, nil
}

func (s *DynamoDBStore) ApprovePairingSession(ctx context.Context, lookupID string, host *StoredHost, hostTokenHash, hpkeEnc, hpkeCiphertext []byte, now time.Time) error {
	item, err := s.getPairingItem(ctx, lookupID)
	if err != nil {
		return err
	}
	p := item.toPairingSession()
	if !now.Before(p.ExpiresAt) {
		_ = s.deletePairingIfExpired(ctx, lookupID, item.ExpiresAtNS, item.Generation)
		return ErrExpired
	}
	if p.Approved {
		return ErrConflict
	}

	createdSec, createdNS := timeToSecNS(host.CreatedAt)
	hostAV, err := attributevalue.MarshalMap(ddbHostItem{
		PK:          userPK(host.UserID),
		SK:          hostSK(host.ID),
		EntityType:  ddbEntityHost,
		HostID:      host.ID,
		UserID:      host.UserID,
		Name:        host.Name,
		TokenHash:   bytes.Clone(hostTokenHash),
		CreatedAt:   createdSec,
		CreatedAtNS: createdNS,
	})
	if err != nil {
		return err
	}
	tokHex := tokenKey(hostTokenHash)
	tokAV, err := attributevalue.MarshalMap(ddbTokenItem{
		PK:         tokenPK(tokHex),
		SK:         metaSK(),
		GSI1PK:     userPK(host.UserID),
		GSI1SK:     tokenPK(tokHex),
		EntityType: ddbEntityToken,
		TokenHash:  tokHex,
		Kind:       int(PrincipalHost),
		UserID:     host.UserID,
		HostID:     host.ID,
	})
	if err != nil {
		return err
	}
	_, nowNS := timeToSecNS(now)

	_, err = s.client.TransactWriteItems(ctx, &dynamodb.TransactWriteItemsInput{
		TransactItems: []types.TransactWriteItem{
			{
				ConditionCheck: &types.ConditionCheck{
					TableName:           &s.tableName,
					Key:                 ddbKey(userPK(host.UserID), accountSK()),
					ConditionExpression: aws.String("attribute_exists(pk)"),
				},
			},
			{
				Put: &types.Put{
					TableName:           &s.tableName,
					Item:                hostAV,
					ConditionExpression: aws.String("attribute_not_exists(pk)"),
				},
			},
			{
				Put: &types.Put{
					TableName:           &s.tableName,
					Item:                tokAV,
					ConditionExpression: aws.String("attribute_not_exists(pk)"),
				},
			},
			{
				Update: &types.Update{
					TableName:           &s.tableName,
					Key:                 ddbKey(pairingPK(lookupID), metaSK()),
					UpdateExpression:    aws.String("SET approved = :true, host_id = :hid, hpke_enc = :enc, hpke_ciphertext = :ct, generation = :nextGen"),
					ConditionExpression: aws.String("attribute_exists(pk) AND approved = :false AND expires_at_ns = :obsExpNS AND expires_at_ns > :nowNS AND " + pairingGenerationCondition(item.Generation)),
					ExpressionAttributeValues: map[string]types.AttributeValue{
						":true":     &types.AttributeValueMemberBOOL{Value: true},
						":false":    &types.AttributeValueMemberBOOL{Value: false},
						":hid":      &types.AttributeValueMemberS{Value: host.ID},
						":enc":      &types.AttributeValueMemberB{Value: bytes.Clone(hpkeEnc)},
						":ct":       &types.AttributeValueMemberB{Value: bytes.Clone(hpkeCiphertext)},
						":nowNS":    &types.AttributeValueMemberN{Value: strconv.FormatInt(nowNS, 10)},
						":obsExpNS": &types.AttributeValueMemberN{Value: strconv.FormatInt(item.ExpiresAtNS, 10)},
						":obsGen":   &types.AttributeValueMemberN{Value: strconv.FormatInt(item.Generation, 10)},
						":nextGen":  &types.AttributeValueMemberN{Value: strconv.FormatInt(item.Generation+1, 10)},
					},
				},
			},
		},
	})
	if err == nil {
		return nil
	}
	tce, ok := isTransactionCanceled(err)
	if !ok {
		return err
	}
	if reasonIsConditionFailed(tce, 0) {
		return ErrNotFound
	}
	if reasonIsConditionFailed(tce, 3) {
		cur, getErr := s.getPairingItem(ctx, lookupID)
		if getErr != nil {
			return getErr
		}
		if !now.Before(cur.toPairingSession().ExpiresAt) {
			_ = s.deletePairingIfExpired(ctx, lookupID, cur.ExpiresAtNS, cur.Generation)
			return ErrExpired
		}
		return ErrConflict
	}
	if reasonIsConditionFailed(tce, 1) || reasonIsConditionFailed(tce, 2) {
		return ErrConflict
	}
	return err
}

func (s *DynamoDBStore) PollPairingSession(ctx context.Context, lookupID string, pollTokenHash []byte, now time.Time) (*PairingSession, error) {
	item, err := s.getPairingItem(ctx, lookupID)
	if err != nil {
		return nil, err
	}
	p := item.toPairingSession()
	if len(p.PollTokenHash) != sha256.Size || len(pollTokenHash) != sha256.Size ||
		subtle.ConstantTimeCompare(p.PollTokenHash, pollTokenHash) != 1 {
		return nil, ErrUnauthorized
	}
	if !now.Before(p.ExpiresAt) {
		_ = s.deletePairingIfExpired(ctx, lookupID, item.ExpiresAtNS, item.Generation)
		return nil, ErrExpired
	}
	if p.Approved {
		// One-time retrieval: conditionally delete once delivered to host.
		_, delErr := s.client.DeleteItem(ctx, &dynamodb.DeleteItemInput{
			TableName:           &s.tableName,
			Key:                 ddbKey(pairingPK(lookupID), metaSK()),
			ConditionExpression: aws.String("approved = :true AND expires_at_ns = :obsExpNS AND " + pairingGenerationCondition(item.Generation)),
			ExpressionAttributeValues: map[string]types.AttributeValue{
				":true":     &types.AttributeValueMemberBOOL{Value: true},
				":obsExpNS": &types.AttributeValueMemberN{Value: strconv.FormatInt(item.ExpiresAtNS, 10)},
				":obsGen":   &types.AttributeValueMemberN{Value: strconv.FormatInt(item.Generation, 10)},
			},
		})
		if delErr != nil {
			if isConditionFailed(delErr) {
				return nil, ErrNotFound
			}
			return nil, delErr
		}
	}
	return p, nil
}

func (s *DynamoDBStore) CreateRequest(ctx context.Context, rec *pb.AuthRequestRecord) error {
	item := requestToDDBItem(rec)
	av, err := attributevalue.MarshalMap(item)
	if err != nil {
		return err
	}
	txItems := []types.TransactWriteItem{
		{
			ConditionCheck: &types.ConditionCheck{
				TableName:           &s.tableName,
				Key:                 ddbKey(userPK(rec.UserId), accountSK()),
				ConditionExpression: aws.String("attribute_exists(pk)"),
			},
		},
		{
			Put: &types.Put{
				TableName:           &s.tableName,
				Item:                av,
				ConditionExpression: aws.String("attribute_not_exists(pk)"),
			},
		},
	}
	if !protocol.IsTerminalState(rec.State) {
		ptrAV, err := attributevalue.MarshalMap(ddbActiveReqPointerItem{
			PK:         userPK(rec.UserId),
			SK:         activeRequestSK(rec.Id),
			EntityType: ddbEntityActiveReq,
			RequestID:  rec.Id,
			UserID:     rec.UserId,
			CreatedAt:  rec.CreatedAt,
			TTL:        rec.ExpiresAt + requestTTLGraceSeconds,
		})
		if err != nil {
			return err
		}
		txItems = append(txItems, types.TransactWriteItem{
			Put: &types.Put{
				TableName:           &s.tableName,
				Item:                ptrAV,
				ConditionExpression: aws.String("attribute_not_exists(pk)"),
			},
		})
	}
	_, err = s.client.TransactWriteItems(ctx, &dynamodb.TransactWriteItemsInput{
		TransactItems: txItems,
	})
	if err == nil {
		return nil
	}
	if tce, ok := isTransactionCanceled(err); ok {
		if reasonIsConditionFailed(tce, 0) {
			return ErrNotFound
		}
		if reasonIsConditionFailed(tce, 1) || reasonIsConditionFailed(tce, 2) {
			return ErrConflict
		}
	}
	return err
}

func (s *DynamoDBStore) GetRequest(ctx context.Context, requestID string, now time.Time) (*pb.AuthRequestRecord, error) {
	item, err := s.getRequestItem(ctx, requestID)
	if err != nil {
		return nil, err
	}
	rec := item.toAuthRequestRecord()
	applyExpiryInPlace(rec, now)
	return rec, nil
}

func (s *DynamoDBStore) GetRequestMeta(ctx context.Context, requestID string) (*RequestMeta, error) {
	item, err := s.getRequestItem(ctx, requestID)
	if err != nil {
		return nil, err
	}
	return item.toRequestMeta(), nil
}

func (s *DynamoDBStore) listActiveRequestItems(ctx context.Context, userID string) ([]*ddbRequestItem, error) {
	ptrs, err := s.queryAll(ctx, &dynamodb.QueryInput{
		TableName:              &s.tableName,
		KeyConditionExpression: aws.String("pk = :pk AND begins_with(sk, :prefix)"),
		ConsistentRead:         aws.Bool(true),
		ExpressionAttributeValues: map[string]types.AttributeValue{
			":pk":     &types.AttributeValueMemberS{Value: userPK(userID)},
			":prefix": &types.AttributeValueMemberS{Value: "SACTREQ#"},
		},
	})
	if err != nil {
		return nil, err
	}
	if len(ptrs) == 0 {
		return nil, nil
	}

	var stalePtrKeys []map[string]types.AttributeValue
	keys := make([]map[string]types.AttributeValue, 0, len(ptrs))
	ptrSKByReqID := make(map[string]string, len(ptrs))
	for _, raw := range ptrs {
		sk := attrString(raw["sk"])
		if ptrUID := attrString(raw["user_id"]); ptrUID != "" && ptrUID != userID {
			stalePtrKeys = append(stalePtrKeys, ddbKey(attrString(raw["pk"]), sk))
			continue
		}
		reqID := attrString(raw["request_id"])
		if reqID == "" {
			reqID = strings.TrimPrefix(sk, "SACTREQ#")
		}
		if reqID != "" {
			keys = append(keys, ddbKey(requestPK(reqID), metaSK()))
			ptrSKByReqID[reqID] = sk
		}
	}
	rawReqs, err := s.batchGetConsistent(ctx, keys)
	if err != nil {
		return nil, err
	}

	out := make([]*ddbRequestItem, 0, len(rawReqs))
	for _, raw := range rawReqs {
		var item ddbRequestItem
		if err := attributevalue.UnmarshalMap(raw, &item); err != nil {
			return nil, err
		}
		if item.UserID != userID || item.RelayMode != ddbRelayModeServerless {
			if sk, ok := ptrSKByReqID[item.ID]; ok {
				stalePtrKeys = append(stalePtrKeys, ddbKey(userPK(userID), sk))
			}
			continue
		}
		out = append(out, &item)
	}
	if len(stalePtrKeys) > 0 {
		_ = s.batchDeleteKeys(ctx, stalePtrKeys)
	}
	return out, nil
}

func (s *DynamoDBStore) ListActiveRequests(ctx context.Context, userID string, now time.Time) ([]*pb.AuthRequestRecord, error) {
	items, err := s.listActiveRequestItems(ctx, userID)
	if err != nil {
		return nil, err
	}
	var out []*pb.AuthRequestRecord
	for _, item := range items {
		rec := item.toAuthRequestRecord()
		applyExpiryInPlace(rec, now)
		if !protocol.IsTerminalState(rec.State) {
			out = append(out, rec)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].CreatedAt == out[j].CreatedAt {
			return out[i].Id < out[j].Id
		}
		return out[i].CreatedAt < out[j].CreatedAt
	})
	return out, nil
}

func (s *DynamoDBStore) ListActiveRequestMetas(ctx context.Context, userID string) ([]*RequestMeta, error) {
	items, err := s.listActiveRequestItems(ctx, userID)
	if err != nil {
		return nil, err
	}
	var out []*RequestMeta
	for _, item := range items {
		if !protocol.IsTerminalState(pb.RequestState(item.State)) {
			out = append(out, item.toRequestMeta())
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Record.CreatedAt == out[j].Record.CreatedAt {
			return out[i].Record.Id < out[j].Record.Id
		}
		return out[i].Record.CreatedAt < out[j].Record.CreatedAt
	})
	return out, nil
}

func (s *DynamoDBStore) TryAcquireReadyLock(ctx context.Context, userID, requestID, deviceID string, leaseUntil, now time.Time) (*pb.AuthRequestRecord, error) {
	nowSec := now.Unix()
	leaseSec := int64(0)
	if !leaseUntil.IsZero() {
		leaseSec = leaseUntil.Unix()
	}
	out, err := s.client.UpdateItem(ctx, &dynamodb.UpdateItemInput{
		TableName:        &s.tableName,
		Key:              ddbKey(requestPK(requestID), metaSK()),
		UpdateExpression: aws.String("SET #state = :inProgress, active_device_id = :devID, attempt = attempt + :one, attempt_lease_until = :leaseUntil REMOVE snooze_until"),
		ConditionExpression: aws.String(
			"attribute_exists(pk) AND relay_mode = :serverlessMode AND user_id = :uid AND (#state = :pending OR #state = :snoozed) AND expires_at > :nowSec",
		),
		ExpressionAttributeNames: map[string]string{
			"#state": "state",
		},
		ExpressionAttributeValues: map[string]types.AttributeValue{
			":serverlessMode": &types.AttributeValueMemberS{Value: ddbRelayModeServerless},
			":inProgress":     &types.AttributeValueMemberN{Value: strconv.Itoa(int(pb.RequestState_REQUEST_STATE_IN_PROGRESS))},
			":pending":        &types.AttributeValueMemberN{Value: strconv.Itoa(int(pb.RequestState_REQUEST_STATE_PENDING))},
			":snoozed":        &types.AttributeValueMemberN{Value: strconv.Itoa(int(pb.RequestState_REQUEST_STATE_SNOOZED))},
			":devID":          &types.AttributeValueMemberS{Value: deviceID},
			":one":            &types.AttributeValueMemberN{Value: "1"},
			":leaseUntil":     &types.AttributeValueMemberN{Value: strconv.FormatInt(leaseSec, 10)},
			":uid":            &types.AttributeValueMemberS{Value: userID},
			":nowSec":         &types.AttributeValueMemberN{Value: strconv.FormatInt(nowSec, 10)},
		},
		ReturnValues: types.ReturnValueAllNew,
	})
	if err == nil {
		return unmarshalRequestOutput(out.Attributes)
	}
	if !isConditionFailed(err) {
		return nil, err
	}

	item, getErr := s.getRequestItem(ctx, requestID)
	if getErr != nil {
		return nil, getErr
	}
	rec := item.toAuthRequestRecord()
	if rec.UserId != userID {
		return nil, ErrNotFound
	}
	if !protocol.IsTerminalState(rec.State) && nowSec >= rec.ExpiresAt {
		_, _ = s.ExpireRequest(ctx, requestID, now)
		return nil, ErrExpired
	}
	if rec.State == pb.RequestState_REQUEST_STATE_IN_PROGRESS {
		return nil, ErrAlreadyInProgress
	}
	return nil, ErrInvalidState
}

func (s *DynamoDBStore) ReleaseReadyLock(ctx context.Context, requestID string, attempt uint32, now time.Time) (*pb.AuthRequestRecord, bool, error) {
	nowSec := now.Unix()
	out, err := s.client.UpdateItem(ctx, &dynamodb.UpdateItemInput{
		TableName: &s.tableName,
		Key:       ddbKey(requestPK(requestID), metaSK()),
		UpdateExpression: aws.String(
			"SET #state = :pending, mac_notified_at = :zero, mac_acked = :false, mobile_escalated = :false, mac_grace_until = :zero, apns_retry_at = :zero REMOVE active_device_id, attempt_lease_until",
		),
		ConditionExpression: aws.String(
			"attribute_exists(pk) AND relay_mode = :serverlessMode AND #state = :inProgress AND attempt = :attempt AND expires_at > :nowSec",
		),
		ExpressionAttributeNames: map[string]string{
			"#state": "state",
		},
		ExpressionAttributeValues: map[string]types.AttributeValue{
			":serverlessMode": &types.AttributeValueMemberS{Value: ddbRelayModeServerless},
			":pending":        &types.AttributeValueMemberN{Value: strconv.Itoa(int(pb.RequestState_REQUEST_STATE_PENDING))},
			":inProgress":     &types.AttributeValueMemberN{Value: strconv.Itoa(int(pb.RequestState_REQUEST_STATE_IN_PROGRESS))},
			":attempt":        &types.AttributeValueMemberN{Value: strconv.FormatUint(uint64(attempt), 10)},
			":nowSec":         &types.AttributeValueMemberN{Value: strconv.FormatInt(nowSec, 10)},
			":zero":           &types.AttributeValueMemberN{Value: "0"},
			":false":          &types.AttributeValueMemberBOOL{Value: false},
		},
		ReturnValues: types.ReturnValueAllNew,
	})
	if err == nil {
		rec, err := unmarshalRequestOutput(out.Attributes)
		return rec, err == nil, err
	}
	if !isConditionFailed(err) {
		return nil, false, err
	}

	item, getErr := s.getRequestItem(ctx, requestID)
	if getErr != nil {
		return nil, false, getErr
	}
	rec := item.toAuthRequestRecord()
	if !protocol.IsTerminalState(rec.State) && nowSec >= rec.ExpiresAt {
		if _, expErr := s.ExpireRequest(ctx, requestID, now); expErr != nil && !errors.Is(expErr, ErrInvalidState) && !errors.Is(expErr, ErrNotFound) {
			return nil, false, expErr
		}
		return nil, false, ErrExpired
	}
	return rec, false, nil
}

func (s *DynamoDBStore) ReleaseExpiredAttemptLease(ctx context.Context, requestID string, attempt uint32, evalTime time.Time) (*RequestMeta, bool, error) {
	evalSec := evalTime.Unix()
	out, err := s.client.UpdateItem(ctx, &dynamodb.UpdateItemInput{
		TableName: &s.tableName,
		Key:       ddbKey(requestPK(requestID), metaSK()),
		UpdateExpression: aws.String(
			"SET #state = :pending, mac_notified_at = :zero, mac_acked = :false, mobile_escalated = :false, mac_grace_until = :zero, apns_retry_at = :zero REMOVE active_device_id, attempt_lease_until",
		),
		ConditionExpression: aws.String(
			"attribute_exists(pk) AND relay_mode = :serverlessMode AND #state = :inProgress AND attempt = :attempt AND attempt_lease_until > :zero AND attempt_lease_until <= :evalSec AND expires_at > :evalSec",
		),
		ExpressionAttributeNames: map[string]string{
			"#state": "state",
		},
		ExpressionAttributeValues: map[string]types.AttributeValue{
			":serverlessMode": &types.AttributeValueMemberS{Value: ddbRelayModeServerless},
			":pending":        &types.AttributeValueMemberN{Value: strconv.Itoa(int(pb.RequestState_REQUEST_STATE_PENDING))},
			":inProgress":     &types.AttributeValueMemberN{Value: strconv.Itoa(int(pb.RequestState_REQUEST_STATE_IN_PROGRESS))},
			":attempt":        &types.AttributeValueMemberN{Value: strconv.FormatUint(uint64(attempt), 10)},
			":evalSec":        &types.AttributeValueMemberN{Value: strconv.FormatInt(evalSec, 10)},
			":zero":           &types.AttributeValueMemberN{Value: "0"},
			":false":          &types.AttributeValueMemberBOOL{Value: false},
		},
		ReturnValues: types.ReturnValueAllNew,
	})
	if err == nil {
		meta, err := unmarshalRequestMetaOutput(out.Attributes)
		return meta, err == nil, err
	}
	if !isConditionFailed(err) {
		return nil, false, err
	}
	item, getErr := s.getRequestItem(ctx, requestID)
	if getErr != nil {
		return nil, false, getErr
	}
	return item.toRequestMeta(), false, nil
}

func (s *DynamoDBStore) CompleteRequest(ctx context.Context, requestID string, attempt uint32, now time.Time) (*pb.AuthRequestRecord, error) {
	nowSec := now.Unix()
	item, err := s.getRequestItem(ctx, requestID)
	if err != nil {
		return nil, err
	}
	_, err = s.client.TransactWriteItems(ctx, &dynamodb.TransactWriteItemsInput{
		TransactItems: []types.TransactWriteItem{
			{
				Update: &types.Update{
					TableName:        &s.tableName,
					Key:              ddbKey(requestPK(requestID), metaSK()),
					UpdateExpression: aws.String("SET #state = :completed REMOVE active_device_id, snooze_until, attempt_lease_until"),
					ConditionExpression: aws.String(
						"attribute_exists(pk) AND relay_mode = :serverlessMode AND #state = :inProgress AND attempt = :attempt AND expires_at > :nowSec",
					),
					ExpressionAttributeNames: map[string]string{
						"#state": "state",
					},
					ExpressionAttributeValues: map[string]types.AttributeValue{
						":serverlessMode": &types.AttributeValueMemberS{Value: ddbRelayModeServerless},
						":completed":      &types.AttributeValueMemberN{Value: strconv.Itoa(int(pb.RequestState_REQUEST_STATE_COMPLETED))},
						":inProgress":     &types.AttributeValueMemberN{Value: strconv.Itoa(int(pb.RequestState_REQUEST_STATE_IN_PROGRESS))},
						":attempt":        &types.AttributeValueMemberN{Value: strconv.FormatUint(uint64(attempt), 10)},
						":nowSec":         &types.AttributeValueMemberN{Value: strconv.FormatInt(nowSec, 10)},
					},
				},
			},
			{
				Delete: &types.Delete{
					TableName: &s.tableName,
					Key:       ddbKey(userPK(item.UserID), activeRequestSK(requestID)),
				},
			},
		},
	})
	if err == nil {
		rec := item.toAuthRequestRecord()
		rec.State = pb.RequestState_REQUEST_STATE_COMPLETED
		rec.ActiveDeviceId = nil
		rec.SnoozeUntil = nil
		return rec, nil
	}
	tce, ok := isTransactionCanceled(err)
	if !ok || !reasonIsConditionFailed(tce, 0) {
		return nil, err
	}

	cur, getErr := s.getRequestItem(ctx, requestID)
	if getErr != nil {
		return nil, getErr
	}
	rec := cur.toAuthRequestRecord()
	if !protocol.IsTerminalState(rec.State) && nowSec >= rec.ExpiresAt {
		_, _ = s.ExpireRequest(ctx, requestID, now)
		return nil, ErrExpired
	}
	return nil, ErrInvalidState
}

func (s *DynamoDBStore) SnoozeRequest(ctx context.Context, userID, requestID string, triggerAt, escalateAt, now time.Time) (*pb.AuthRequestRecord, bool, error) {
	nowSec := now.Unix()
	item, err := s.getRequestItem(ctx, requestID)
	if err != nil {
		return nil, false, err
	}
	rec := item.toAuthRequestRecord()
	if rec.UserId != userID {
		return nil, false, ErrNotFound
	}
	if !protocol.IsTerminalState(rec.State) && nowSec >= rec.ExpiresAt {
		_, _ = s.ExpireRequest(ctx, requestID, now)
		return nil, false, ErrExpired
	}
	if rec.State != pb.RequestState_REQUEST_STATE_PENDING && rec.State != pb.RequestState_REQUEST_STATE_SNOOZED {
		return nil, false, ErrInvalidState
	}

	trigUnix := triggerAt.Unix()
	if trigUnix >= rec.ExpiresAt {
		trigUnix = rec.ExpiresAt
	}
	escUnix := escalateAt.Unix()
	if escUnix > rec.ExpiresAt {
		escUnix = rec.ExpiresAt
	}

	out, err := s.client.UpdateItem(ctx, &dynamodb.UpdateItemInput{
		TableName: &s.tableName,
		Key:       ddbKey(requestPK(requestID), metaSK()),
		UpdateExpression: aws.String(
			"SET #state = :snoozed, trigger_at = :trig, escalate_at = :esc, snooze_until = :trig, mac_notified_at = :zero, mac_acked = :false, mobile_escalated = :false, mac_grace_until = :zero, apns_retry_at = :zero REMOVE active_device_id, attempt_lease_until",
		),
		ConditionExpression: aws.String(
			"attribute_exists(pk) AND relay_mode = :serverlessMode AND user_id = :uid AND (#state = :pending OR #state = :snoozed) AND expires_at > :nowSec",
		),
		ExpressionAttributeNames: map[string]string{
			"#state": "state",
		},
		ExpressionAttributeValues: map[string]types.AttributeValue{
			":serverlessMode": &types.AttributeValueMemberS{Value: ddbRelayModeServerless},
			":snoozed":        &types.AttributeValueMemberN{Value: strconv.Itoa(int(pb.RequestState_REQUEST_STATE_SNOOZED))},
			":pending":        &types.AttributeValueMemberN{Value: strconv.Itoa(int(pb.RequestState_REQUEST_STATE_PENDING))},
			":trig":           &types.AttributeValueMemberN{Value: strconv.FormatInt(trigUnix, 10)},
			":esc":            &types.AttributeValueMemberN{Value: strconv.FormatInt(escUnix, 10)},
			":uid":            &types.AttributeValueMemberS{Value: userID},
			":nowSec":         &types.AttributeValueMemberN{Value: strconv.FormatInt(nowSec, 10)},
			":zero":           &types.AttributeValueMemberN{Value: "0"},
			":false":          &types.AttributeValueMemberBOOL{Value: false},
		},
		ReturnValues: types.ReturnValueAllOld,
	})
	if err == nil {
		var oldItem ddbRequestItem
		if err := attributevalue.UnmarshalMap(out.Attributes, &oldItem); err != nil {
			return nil, false, err
		}
		updated := oldItem.toAuthRequestRecord()
		updated.State = pb.RequestState_REQUEST_STATE_SNOOZED
		updated.TriggerAt = trigUnix
		updated.EscalateAt = escUnix
		updated.SnoozeUntil = &trigUnix
		updated.ActiveDeviceId = nil
		return updated, oldItem.MobileEscalated, nil
	}
	if !isConditionFailed(err) {
		return nil, false, err
	}

	item, getErr := s.getRequestItem(ctx, requestID)
	if getErr != nil {
		return nil, false, getErr
	}
	rec = item.toAuthRequestRecord()
	if rec.UserId != userID {
		return nil, false, ErrNotFound
	}
	if !protocol.IsTerminalState(rec.State) && nowSec >= rec.ExpiresAt {
		_, _ = s.ExpireRequest(ctx, requestID, now)
		return nil, false, ErrExpired
	}
	return nil, false, ErrInvalidState
}

func (s *DynamoDBStore) ResumeSnoozedRequest(ctx context.Context, requestID string, now time.Time) (*pb.AuthRequestRecord, error) {
	nowSec := now.Unix()
	out, err := s.client.UpdateItem(ctx, &dynamodb.UpdateItemInput{
		TableName: &s.tableName,
		Key:       ddbKey(requestPK(requestID), metaSK()),
		UpdateExpression: aws.String(
			"SET #state = :pending, mac_notified_at = :zero, mac_acked = :false, mobile_escalated = :false, mac_grace_until = :zero, apns_retry_at = :zero REMOVE snooze_until",
		),
		ConditionExpression: aws.String(
			"attribute_exists(pk) AND relay_mode = :serverlessMode AND #state = :snoozed AND trigger_at <= :nowSec AND expires_at > :nowSec",
		),
		ExpressionAttributeNames: map[string]string{
			"#state": "state",
		},
		ExpressionAttributeValues: map[string]types.AttributeValue{
			":serverlessMode": &types.AttributeValueMemberS{Value: ddbRelayModeServerless},
			":pending":        &types.AttributeValueMemberN{Value: strconv.Itoa(int(pb.RequestState_REQUEST_STATE_PENDING))},
			":snoozed":        &types.AttributeValueMemberN{Value: strconv.Itoa(int(pb.RequestState_REQUEST_STATE_SNOOZED))},
			":nowSec":         &types.AttributeValueMemberN{Value: strconv.FormatInt(nowSec, 10)},
			":zero":           &types.AttributeValueMemberN{Value: "0"},
			":false":          &types.AttributeValueMemberBOOL{Value: false},
		},
		ReturnValues: types.ReturnValueAllNew,
	})
	if err == nil {
		return unmarshalRequestOutput(out.Attributes)
	}
	if !isConditionFailed(err) {
		return nil, err
	}

	item, getErr := s.getRequestItem(ctx, requestID)
	if getErr != nil {
		return nil, getErr
	}
	rec := item.toAuthRequestRecord()
	if !protocol.IsTerminalState(rec.State) && nowSec >= rec.ExpiresAt {
		if expired, expErr := s.ExpireRequest(ctx, requestID, now); expErr == nil {
			return expired, nil
		}
		applyExpiryInPlace(rec, now)
		return rec, nil
	}
	return nil, ErrInvalidState
}

func (s *DynamoDBStore) DenyRequest(ctx context.Context, userID, requestID string, denyReason *pb.SealedEnvelope, now time.Time) (*pb.AuthRequestRecord, error) {
	nowSec := now.Unix()
	item, err := s.getRequestItem(ctx, requestID)
	if err != nil {
		return nil, err
	}
	if item.UserID != userID {
		return nil, ErrNotFound
	}
	setExpr := "SET #state = :denied"
	values := map[string]types.AttributeValue{
		":serverlessMode": &types.AttributeValueMemberS{Value: ddbRelayModeServerless},
		":denied":         &types.AttributeValueMemberN{Value: strconv.Itoa(int(pb.RequestState_REQUEST_STATE_DENIED))},
		":pending":        &types.AttributeValueMemberN{Value: strconv.Itoa(int(pb.RequestState_REQUEST_STATE_PENDING))},
		":snoozed":        &types.AttributeValueMemberN{Value: strconv.Itoa(int(pb.RequestState_REQUEST_STATE_SNOOZED))},
		":inProgress":     &types.AttributeValueMemberN{Value: strconv.Itoa(int(pb.RequestState_REQUEST_STATE_IN_PROGRESS))},
		":uid":            &types.AttributeValueMemberS{Value: userID},
		":nowSec":         &types.AttributeValueMemberN{Value: strconv.FormatInt(nowSec, 10)},
	}
	if denyReason != nil {
		if item.PayloadSalt == nil {
			return nil, ErrInvalidState
		}
		// Written in the same conditional update as the state transition so the
		// opaque envelope is stored if and only if this denial wins.
		setExpr += ", deny_reason_present = :drPresent, deny_reason_version = :drVersion, deny_reason_salt = :drSalt, deny_reason_ciphertext = :drCiphertext"
		values[":drPresent"] = &types.AttributeValueMemberBOOL{Value: true}
		values[":drVersion"] = &types.AttributeValueMemberN{Value: strconv.FormatUint(uint64(denyReason.Version), 10)}
		values[":drSalt"] = &types.AttributeValueMemberB{Value: bytes.Clone(denyReason.Salt)}
		values[":drCiphertext"] = &types.AttributeValueMemberB{Value: bytes.Clone(denyReason.Ciphertext)}
	}
	_, err = s.client.TransactWriteItems(ctx, &dynamodb.TransactWriteItemsInput{
		TransactItems: []types.TransactWriteItem{
			{
				Update: &types.Update{
					TableName:        &s.tableName,
					Key:              ddbKey(requestPK(requestID), metaSK()),
					UpdateExpression: aws.String(setExpr + " REMOVE active_device_id, snooze_until, attempt_lease_until"),
					ConditionExpression: aws.String(
						"attribute_exists(pk) AND relay_mode = :serverlessMode AND user_id = :uid AND (#state = :pending OR #state = :snoozed OR #state = :inProgress) AND expires_at > :nowSec",
					),
					ExpressionAttributeNames: map[string]string{
						"#state": "state",
					},
					ExpressionAttributeValues: values,
				},
			},
			{
				Delete: &types.Delete{
					TableName: &s.tableName,
					Key:       ddbKey(userPK(userID), activeRequestSK(requestID)),
				},
			},
		},
	})
	if err == nil {
		rec := item.toAuthRequestRecord()
		rec.State = pb.RequestState_REQUEST_STATE_DENIED
		rec.ActiveDeviceId = nil
		rec.SnoozeUntil = nil
		rec.DenyReason = proto.CloneOf(denyReason)
		return rec, nil
	}
	tce, ok := isTransactionCanceled(err)
	if !ok || !reasonIsConditionFailed(tce, 0) {
		return nil, err
	}

	cur, getErr := s.getRequestItem(ctx, requestID)
	if getErr != nil {
		return nil, getErr
	}
	rec := cur.toAuthRequestRecord()
	if rec.UserId != userID {
		return nil, ErrNotFound
	}
	if !protocol.IsTerminalState(rec.State) && nowSec >= rec.ExpiresAt {
		_, _ = s.ExpireRequest(ctx, requestID, now)
		return nil, ErrExpired
	}
	return nil, ErrInvalidState
}

func (s *DynamoDBStore) CancelRequest(ctx context.Context, userID, hostID, requestID string, now time.Time) (*pb.AuthRequestRecord, error) {
	nowSec := now.Unix()
	item, err := s.getRequestItem(ctx, requestID)
	if err != nil {
		return nil, err
	}
	if item.UserID != userID || item.HostID != hostID {
		return nil, ErrNotFound
	}
	_, err = s.client.TransactWriteItems(ctx, &dynamodb.TransactWriteItemsInput{
		TransactItems: []types.TransactWriteItem{
			{
				Update: &types.Update{
					TableName:        &s.tableName,
					Key:              ddbKey(requestPK(requestID), metaSK()),
					UpdateExpression: aws.String("SET #state = :cancelled REMOVE active_device_id, snooze_until, attempt_lease_until"),
					ConditionExpression: aws.String(
						"attribute_exists(pk) AND relay_mode = :serverlessMode AND user_id = :uid AND host_id = :hid AND (#state = :pending OR #state = :snoozed OR #state = :inProgress) AND expires_at > :nowSec",
					),
					ExpressionAttributeNames: map[string]string{
						"#state": "state",
					},
					ExpressionAttributeValues: map[string]types.AttributeValue{
						":serverlessMode": &types.AttributeValueMemberS{Value: ddbRelayModeServerless},
						":cancelled":      &types.AttributeValueMemberN{Value: strconv.Itoa(int(pb.RequestState_REQUEST_STATE_CANCELLED))},
						":pending":        &types.AttributeValueMemberN{Value: strconv.Itoa(int(pb.RequestState_REQUEST_STATE_PENDING))},
						":snoozed":        &types.AttributeValueMemberN{Value: strconv.Itoa(int(pb.RequestState_REQUEST_STATE_SNOOZED))},
						":inProgress":     &types.AttributeValueMemberN{Value: strconv.Itoa(int(pb.RequestState_REQUEST_STATE_IN_PROGRESS))},
						":uid":            &types.AttributeValueMemberS{Value: userID},
						":hid":            &types.AttributeValueMemberS{Value: hostID},
						":nowSec":         &types.AttributeValueMemberN{Value: strconv.FormatInt(nowSec, 10)},
					},
				},
			},
			{
				Delete: &types.Delete{
					TableName: &s.tableName,
					Key:       ddbKey(userPK(userID), activeRequestSK(requestID)),
				},
			},
		},
	})
	if err == nil {
		rec := item.toAuthRequestRecord()
		rec.State = pb.RequestState_REQUEST_STATE_CANCELLED
		rec.ActiveDeviceId = nil
		rec.SnoozeUntil = nil
		return rec, nil
	}
	tce, ok := isTransactionCanceled(err)
	if !ok || !reasonIsConditionFailed(tce, 0) {
		return nil, err
	}

	cur, getErr := s.getRequestItem(ctx, requestID)
	if getErr != nil {
		return nil, getErr
	}
	rec := cur.toAuthRequestRecord()
	if rec.UserId != userID || rec.HostId != hostID {
		return nil, ErrNotFound
	}
	if !protocol.IsTerminalState(rec.State) && nowSec >= rec.ExpiresAt {
		_, _ = s.ExpireRequest(ctx, requestID, now)
		return nil, ErrExpired
	}
	return nil, ErrInvalidState
}

func (s *DynamoDBStore) ExpireRequest(ctx context.Context, requestID string, now time.Time) (*pb.AuthRequestRecord, error) {
	nowSec := now.Unix()
	item, err := s.getRequestItem(ctx, requestID)
	if err != nil {
		return nil, err
	}
	_, err = s.client.TransactWriteItems(ctx, &dynamodb.TransactWriteItemsInput{
		TransactItems: []types.TransactWriteItem{
			{
				Update: &types.Update{
					TableName:        &s.tableName,
					Key:              ddbKey(requestPK(requestID), metaSK()),
					UpdateExpression: aws.String("SET #state = :expired REMOVE active_device_id, snooze_until, attempt_lease_until"),
					ConditionExpression: aws.String(
						"attribute_exists(pk) AND relay_mode = :serverlessMode AND (#state = :pending OR #state = :snoozed OR #state = :inProgress) AND expires_at <= :nowSec",
					),
					ExpressionAttributeNames: map[string]string{
						"#state": "state",
					},
					ExpressionAttributeValues: map[string]types.AttributeValue{
						":serverlessMode": &types.AttributeValueMemberS{Value: ddbRelayModeServerless},
						":expired":        &types.AttributeValueMemberN{Value: strconv.Itoa(int(pb.RequestState_REQUEST_STATE_EXPIRED))},
						":pending":        &types.AttributeValueMemberN{Value: strconv.Itoa(int(pb.RequestState_REQUEST_STATE_PENDING))},
						":snoozed":        &types.AttributeValueMemberN{Value: strconv.Itoa(int(pb.RequestState_REQUEST_STATE_SNOOZED))},
						":inProgress":     &types.AttributeValueMemberN{Value: strconv.Itoa(int(pb.RequestState_REQUEST_STATE_IN_PROGRESS))},
						":nowSec":         &types.AttributeValueMemberN{Value: strconv.FormatInt(nowSec, 10)},
					},
				},
			},
			{
				Delete: &types.Delete{
					TableName: &s.tableName,
					Key:       ddbKey(userPK(item.UserID), activeRequestSK(requestID)),
				},
			},
		},
	})
	if err == nil {
		rec := item.toAuthRequestRecord()
		rec.State = pb.RequestState_REQUEST_STATE_EXPIRED
		rec.ActiveDeviceId = nil
		rec.SnoozeUntil = nil
		return rec, nil
	}
	tce, ok := isTransactionCanceled(err)
	if !ok || !reasonIsConditionFailed(tce, 0) {
		return nil, err
	}
	if _, getErr := s.getRequestItem(ctx, requestID); getErr != nil {
		return nil, getErr
	}
	return nil, ErrInvalidState
}

func (s *DynamoDBStore) BindHostSession(ctx context.Context, requestID, hostID, connID string, hostNonce []byte, now time.Time) (*BindHostResult, error) {
	nowSec := now.Unix()
	for retry := 0; retry < 5; retry++ {
		cur, err := s.getRequestItem(ctx, requestID)
		if err != nil {
			return nil, err
		}
		if cur.HostID != hostID {
			return nil, ErrUnauthorized
		}
		curState := pb.RequestState(cur.State)
		if protocol.IsTerminalState(curState) || nowSec >= cur.ExpiresAt {
			return &BindHostResult{Meta: cur.toRequestMeta(), WasTerminal: true}, nil
		}
		if cur.HostConnID == connID {
			return &BindHostResult{Meta: cur.toRequestMeta()}, nil
		}

		vals := map[string]types.AttributeValue{
			":serverlessMode": &types.AttributeValueMemberS{Value: ddbRelayModeServerless},
			":hid":            &types.AttributeValueMemberS{Value: hostID},
			":obsState":       &types.AttributeValueMemberN{Value: strconv.Itoa(int(curState))},
			":nowSec":         &types.AttributeValueMemberN{Value: strconv.FormatInt(nowSec, 10)},
			":connID":         &types.AttributeValueMemberS{Value: connID},
			":nonce":          &types.AttributeValueMemberB{Value: bytes.Clone(hostNonce)},
		}
		cond := "attribute_exists(pk) AND relay_mode = :serverlessMode AND host_id = :hid AND #state = :obsState AND expires_at > :nowSec"
		if cur.HostConnID == "" {
			cond += " AND (attribute_not_exists(host_conn_id) OR host_conn_id = :empty)"
			vals[":empty"] = &types.AttributeValueMemberS{Value: ""}
		} else {
			cond += " AND host_conn_id = :obsHostConn"
			vals[":obsHostConn"] = &types.AttributeValueMemberS{Value: cur.HostConnID}
		}

		updateExpr := "SET host_conn_id = :connID, host_nonce = :nonce"
		if curState == pb.RequestState_REQUEST_STATE_IN_PROGRESS {
			cond += " AND attempt = :obsAttempt"
			vals[":obsAttempt"] = &types.AttributeValueMemberN{Value: strconv.FormatUint(uint64(cur.Attempt), 10)}
			vals[":pending"] = &types.AttributeValueMemberN{Value: strconv.Itoa(int(pb.RequestState_REQUEST_STATE_PENDING))}
			vals[":zero"] = &types.AttributeValueMemberN{Value: "0"}
			vals[":false"] = &types.AttributeValueMemberBOOL{Value: false}
			updateExpr = "SET host_conn_id = :connID, host_nonce = :nonce, #state = :pending, mac_notified_at = :zero, mac_acked = :false, mobile_escalated = :false, mac_grace_until = :zero, apns_retry_at = :zero REMOVE active_device_id, attempt_lease_until"
		}

		out, err := s.client.UpdateItem(ctx, &dynamodb.UpdateItemInput{
			TableName:                 &s.tableName,
			Key:                       ddbKey(requestPK(requestID), metaSK()),
			UpdateExpression:          aws.String(updateExpr),
			ConditionExpression:       aws.String(cond),
			ExpressionAttributeNames:  map[string]string{"#state": "state"},
			ExpressionAttributeValues: vals,
			ReturnValues:              types.ReturnValueAllOld,
		})
		if err != nil {
			if isConditionFailed(err) {
				continue
			}
			return nil, err
		}
		var oldItem ddbRequestItem
		if err := attributevalue.UnmarshalMap(out.Attributes, &oldItem); err != nil {
			return nil, err
		}
		newMeta := oldItem.toRequestMeta()
		newMeta.HostConnID = connID
		newMeta.HostNonce = bytes.Clone(hostNonce)
		res := &BindHostResult{
			Meta:          newMeta,
			OldHostConnID: oldItem.HostConnID,
		}
		if curState == pb.RequestState_REQUEST_STATE_IN_PROGRESS {
			res.ReleasedAttempt = oldItem.Attempt
			if oldItem.AppConnID != "" && oldItem.AppAttempt == oldItem.Attempt {
				res.OldAppConnID = oldItem.AppConnID
			}
			newMeta.Record.State = pb.RequestState_REQUEST_STATE_PENDING
			newMeta.Record.ActiveDeviceId = nil
			newMeta.AttemptLeaseUntil = 0
			resetDeliveryFields(newMeta)
		}
		return res, nil
	}
	return nil, ErrConflict
}

func (s *DynamoDBStore) UnbindHostSession(ctx context.Context, requestID, deadConnID string, _ time.Time) (*UnbindHostResult, error) {
	for retry := 0; retry < 5; retry++ {
		cur, err := s.getRequestItem(ctx, requestID)
		if errors.Is(err, ErrNotFound) {
			return &UnbindHostResult{}, nil
		}
		if err != nil {
			return nil, err
		}
		curState := pb.RequestState(cur.State)
		if protocol.IsTerminalState(curState) || cur.HostConnID != deadConnID {
			return &UnbindHostResult{Meta: cur.toRequestMeta()}, nil
		}

		vals := map[string]types.AttributeValue{
			":serverlessMode": &types.AttributeValueMemberS{Value: ddbRelayModeServerless},
			":obsState":       &types.AttributeValueMemberN{Value: strconv.Itoa(int(curState))},
			":obsHostConn":    &types.AttributeValueMemberS{Value: deadConnID},
		}
		cond := "attribute_exists(pk) AND relay_mode = :serverlessMode AND #state = :obsState AND host_conn_id = :obsHostConn"
		updateExpr := "REMOVE host_conn_id, host_nonce"
		if curState == pb.RequestState_REQUEST_STATE_IN_PROGRESS {
			cond += " AND attempt = :obsAttempt"
			vals[":obsAttempt"] = &types.AttributeValueMemberN{Value: strconv.FormatUint(uint64(cur.Attempt), 10)}
			vals[":pending"] = &types.AttributeValueMemberN{Value: strconv.Itoa(int(pb.RequestState_REQUEST_STATE_PENDING))}
			vals[":zero"] = &types.AttributeValueMemberN{Value: "0"}
			vals[":false"] = &types.AttributeValueMemberBOOL{Value: false}
			updateExpr = "SET #state = :pending, mac_notified_at = :zero, mac_acked = :false, mobile_escalated = :false, mac_grace_until = :zero, apns_retry_at = :zero REMOVE host_conn_id, host_nonce, active_device_id, attempt_lease_until"
		}

		out, err := s.client.UpdateItem(ctx, &dynamodb.UpdateItemInput{
			TableName:                 &s.tableName,
			Key:                       ddbKey(requestPK(requestID), metaSK()),
			UpdateExpression:          aws.String(updateExpr),
			ConditionExpression:       aws.String(cond),
			ExpressionAttributeNames:  map[string]string{"#state": "state"},
			ExpressionAttributeValues: vals,
			ReturnValues:              types.ReturnValueAllOld,
		})
		if err != nil {
			if isConditionFailed(err) {
				continue
			}
			return nil, err
		}
		var oldItem ddbRequestItem
		if err := attributevalue.UnmarshalMap(out.Attributes, &oldItem); err != nil {
			return nil, err
		}
		newMeta := oldItem.toRequestMeta()
		newMeta.HostConnID = ""
		newMeta.HostNonce = nil
		res := &UnbindHostResult{
			Unbound: true,
			Meta:    newMeta,
		}
		if curState == pb.RequestState_REQUEST_STATE_IN_PROGRESS {
			res.ReleasedAttempt = oldItem.Attempt
			if oldItem.AppConnID != "" && oldItem.AppAttempt == oldItem.Attempt {
				res.OldAppConnID = oldItem.AppConnID
			}
			newMeta.Record.State = pb.RequestState_REQUEST_STATE_PENDING
			newMeta.Record.ActiveDeviceId = nil
			newMeta.AttemptLeaseUntil = 0
			resetDeliveryFields(newMeta)
		}
		return res, nil
	}
	return nil, ErrConflict
}

func (s *DynamoDBStore) BindAppSession(ctx context.Context, requestID, userID, deviceID, connID string, attempt uint32, leaseUntil, now time.Time) (*BindAppResult, error) {
	nowSec := now.Unix()
	leaseSec := leaseUntil.Unix()
	out, err := s.client.UpdateItem(ctx, &dynamodb.UpdateItemInput{
		TableName:        &s.tableName,
		Key:              ddbKey(requestPK(requestID), metaSK()),
		UpdateExpression: aws.String("SET app_conn_id = :connID, app_attempt = :attempt, attempt_lease_until = :leaseUntil"),
		ConditionExpression: aws.String(
			"attribute_exists(pk) AND relay_mode = :serverlessMode AND user_id = :uid AND #state = :inProgress AND active_device_id = :devID AND attempt = :attempt AND expires_at > :nowSec AND attribute_exists(host_conn_id) AND host_conn_id <> :empty",
		),
		ExpressionAttributeNames: map[string]string{"#state": "state"},
		ExpressionAttributeValues: map[string]types.AttributeValue{
			":serverlessMode": &types.AttributeValueMemberS{Value: ddbRelayModeServerless},
			":connID":         &types.AttributeValueMemberS{Value: connID},
			":attempt":        &types.AttributeValueMemberN{Value: strconv.FormatUint(uint64(attempt), 10)},
			":leaseUntil":     &types.AttributeValueMemberN{Value: strconv.FormatInt(leaseSec, 10)},
			":uid":            &types.AttributeValueMemberS{Value: userID},
			":inProgress":     &types.AttributeValueMemberN{Value: strconv.Itoa(int(pb.RequestState_REQUEST_STATE_IN_PROGRESS))},
			":devID":          &types.AttributeValueMemberS{Value: deviceID},
			":nowSec":         &types.AttributeValueMemberN{Value: strconv.FormatInt(nowSec, 10)},
			":empty":          &types.AttributeValueMemberS{Value: ""},
		},
		ReturnValues: types.ReturnValueAllOld,
	})
	if err == nil {
		var oldItem ddbRequestItem
		if err := attributevalue.UnmarshalMap(out.Attributes, &oldItem); err != nil {
			return nil, err
		}
		if len(oldItem.HostNonce) != protocol.SessionNonceSize {
			return nil, ErrHostOffline
		}
		oldAppConnID := ""
		if oldItem.AppConnID != "" && oldItem.AppConnID != connID && oldItem.AppAttempt == attempt {
			oldAppConnID = oldItem.AppConnID
		}
		newMeta := oldItem.toRequestMeta()
		newMeta.AppConnID = connID
		newMeta.AppAttempt = attempt
		newMeta.AttemptLeaseUntil = leaseSec
		return &BindAppResult{
			Meta:         newMeta,
			HostNonce:    bytes.Clone(oldItem.HostNonce),
			HostConnID:   oldItem.HostConnID,
			OldAppConnID: oldAppConnID,
		}, nil
	}
	if !isConditionFailed(err) {
		return nil, err
	}

	cur, getErr := s.getRequestItem(ctx, requestID)
	if getErr != nil {
		return nil, getErr
	}
	if cur.UserID != userID {
		return nil, ErrNotFound
	}
	curState := pb.RequestState(cur.State)
	if protocol.IsTerminalState(curState) {
		return nil, ErrInvalidState
	}
	if nowSec >= cur.ExpiresAt {
		return nil, ErrExpired
	}
	if curState != pb.RequestState_REQUEST_STATE_IN_PROGRESS ||
		aws.ToString(cur.ActiveDeviceID) != deviceID ||
		cur.Attempt != attempt {
		return nil, ErrConflict
	}
	if cur.HostConnID == "" || len(cur.HostNonce) != protocol.SessionNonceSize {
		return nil, ErrHostOffline
	}
	return nil, ErrConflict
}

func (s *DynamoDBStore) RenewAppLease(ctx context.Context, requestID, connID string, attempt uint32, leaseUntil, now time.Time) (*RequestMeta, bool, error) {
	nowSec := now.Unix()
	leaseSec := leaseUntil.Unix()
	out, err := s.client.UpdateItem(ctx, &dynamodb.UpdateItemInput{
		TableName:        &s.tableName,
		Key:              ddbKey(requestPK(requestID), metaSK()),
		UpdateExpression: aws.String("SET attempt_lease_until = :leaseUntil"),
		ConditionExpression: aws.String(
			"attribute_exists(pk) AND relay_mode = :serverlessMode AND #state = :inProgress AND attempt = :attempt AND app_conn_id = :connID AND app_attempt = :attempt AND attribute_exists(host_conn_id) AND host_conn_id <> :empty AND expires_at > :nowSec",
		),
		ExpressionAttributeNames: map[string]string{"#state": "state"},
		ExpressionAttributeValues: map[string]types.AttributeValue{
			":serverlessMode": &types.AttributeValueMemberS{Value: ddbRelayModeServerless},
			":leaseUntil":     &types.AttributeValueMemberN{Value: strconv.FormatInt(leaseSec, 10)},
			":inProgress":     &types.AttributeValueMemberN{Value: strconv.Itoa(int(pb.RequestState_REQUEST_STATE_IN_PROGRESS))},
			":attempt":        &types.AttributeValueMemberN{Value: strconv.FormatUint(uint64(attempt), 10)},
			":connID":         &types.AttributeValueMemberS{Value: connID},
			":empty":          &types.AttributeValueMemberS{Value: ""},
			":nowSec":         &types.AttributeValueMemberN{Value: strconv.FormatInt(nowSec, 10)},
		},
		ReturnValues: types.ReturnValueAllNew,
	})
	if err == nil {
		meta, err := unmarshalRequestMetaOutput(out.Attributes)
		return meta, err == nil, err
	}
	if !isConditionFailed(err) {
		return nil, false, err
	}
	cur, getErr := s.getRequestItem(ctx, requestID)
	if getErr != nil {
		return nil, false, getErr
	}
	return cur.toRequestMeta(), false, nil
}

func (s *DynamoDBStore) UnbindAppSession(ctx context.Context, requestID, deadConnID string, deadAttempt uint32, _ time.Time) (*UnbindAppResult, error) {
	for retry := 0; retry < 5; retry++ {
		cur, err := s.getRequestItem(ctx, requestID)
		if errors.Is(err, ErrNotFound) {
			return &UnbindAppResult{}, nil
		}
		if err != nil {
			return nil, err
		}
		if cur.AppConnID != deadConnID || cur.AppAttempt != deadAttempt {
			return &UnbindAppResult{Meta: cur.toRequestMeta()}, nil
		}

		curState := pb.RequestState(cur.State)
		vals := map[string]types.AttributeValue{
			":serverlessMode": &types.AttributeValueMemberS{Value: ddbRelayModeServerless},
			":obsState":       &types.AttributeValueMemberN{Value: strconv.Itoa(int(curState))},
			":deadConn":       &types.AttributeValueMemberS{Value: deadConnID},
			":deadAttempt":    &types.AttributeValueMemberN{Value: strconv.FormatUint(uint64(deadAttempt), 10)},
		}
		cond := "attribute_exists(pk) AND relay_mode = :serverlessMode AND #state = :obsState AND app_conn_id = :deadConn AND app_attempt = :deadAttempt"
		updateExpr := "REMOVE app_conn_id"
		releaseActive := curState == pb.RequestState_REQUEST_STATE_IN_PROGRESS && cur.Attempt == deadAttempt
		if releaseActive {
			cond += " AND attempt = :deadAttempt"
			vals[":pending"] = &types.AttributeValueMemberN{Value: strconv.Itoa(int(pb.RequestState_REQUEST_STATE_PENDING))}
			vals[":zero"] = &types.AttributeValueMemberN{Value: "0"}
			vals[":false"] = &types.AttributeValueMemberBOOL{Value: false}
			updateExpr = "SET #state = :pending, mac_notified_at = :zero, mac_acked = :false, mobile_escalated = :false, mac_grace_until = :zero, apns_retry_at = :zero REMOVE app_conn_id, active_device_id, attempt_lease_until"
		}

		out, err := s.client.UpdateItem(ctx, &dynamodb.UpdateItemInput{
			TableName:                 &s.tableName,
			Key:                       ddbKey(requestPK(requestID), metaSK()),
			UpdateExpression:          aws.String(updateExpr),
			ConditionExpression:       aws.String(cond),
			ExpressionAttributeNames:  map[string]string{"#state": "state"},
			ExpressionAttributeValues: vals,
			ReturnValues:              types.ReturnValueAllOld,
		})
		if err != nil {
			if isConditionFailed(err) {
				continue
			}
			return nil, err
		}
		var oldItem ddbRequestItem
		if err := attributevalue.UnmarshalMap(out.Attributes, &oldItem); err != nil {
			return nil, err
		}
		newMeta := oldItem.toRequestMeta()
		newMeta.AppConnID = ""
		res := &UnbindAppResult{
			Unbound: true,
			Meta:    newMeta,
		}
		if releaseActive {
			res.HostConnID = oldItem.HostConnID
			res.ReleasedAttempt = deadAttempt
			newMeta.Record.State = pb.RequestState_REQUEST_STATE_PENDING
			newMeta.Record.ActiveDeviceId = nil
			newMeta.AttemptLeaseUntil = 0
			resetDeliveryFields(newMeta)
		}
		return res, nil
	}
	return nil, ErrConflict
}

func (s *DynamoDBStore) MarkRequestMacNotified(ctx context.Context, requestID string, notifiedAt int64) (bool, error) {
	_, err := s.client.UpdateItem(ctx, &dynamodb.UpdateItemInput{
		TableName:        &s.tableName,
		Key:              ddbKey(requestPK(requestID), metaSK()),
		UpdateExpression: aws.String("SET mac_notified_at = :ts, mac_grace_until = :zero"),
		ConditionExpression: aws.String(
			"attribute_exists(pk) AND relay_mode = :serverlessMode AND #state = :pending AND (attribute_not_exists(mac_notified_at) OR mac_notified_at = :zero)",
		),
		ExpressionAttributeNames: map[string]string{"#state": "state"},
		ExpressionAttributeValues: map[string]types.AttributeValue{
			":serverlessMode": &types.AttributeValueMemberS{Value: ddbRelayModeServerless},
			":ts":             &types.AttributeValueMemberN{Value: strconv.FormatInt(notifiedAt, 10)},
			":zero":           &types.AttributeValueMemberN{Value: "0"},
			":pending":        &types.AttributeValueMemberN{Value: strconv.Itoa(int(pb.RequestState_REQUEST_STATE_PENDING))},
		},
	})
	if err == nil {
		return true, nil
	}
	if isConditionFailed(err) {
		return false, nil
	}
	return false, err
}

func (s *DynamoDBStore) MarkRequestMacAcked(ctx context.Context, userID, requestID string) (bool, error) {
	_, err := s.client.UpdateItem(ctx, &dynamodb.UpdateItemInput{
		TableName:           &s.tableName,
		Key:                 ddbKey(requestPK(requestID), metaSK()),
		UpdateExpression:    aws.String("SET mac_acked = :true"),
		ConditionExpression: aws.String("attribute_exists(pk) AND relay_mode = :serverlessMode AND user_id = :uid AND #state = :pending"),
		ExpressionAttributeNames: map[string]string{
			"#state": "state",
		},
		ExpressionAttributeValues: map[string]types.AttributeValue{
			":serverlessMode": &types.AttributeValueMemberS{Value: ddbRelayModeServerless},
			":true":           &types.AttributeValueMemberBOOL{Value: true},
			":uid":            &types.AttributeValueMemberS{Value: userID},
			":pending":        &types.AttributeValueMemberN{Value: strconv.Itoa(int(pb.RequestState_REQUEST_STATE_PENDING))},
		},
	})
	if err == nil {
		return true, nil
	}
	if isConditionFailed(err) {
		return false, nil
	}
	return false, err
}

func (s *DynamoDBStore) SetRequestMacGrace(ctx context.Context, userID, requestID string, graceUntil, nowSec int64) (bool, error) {
	_, err := s.client.UpdateItem(ctx, &dynamodb.UpdateItemInput{
		TableName:        &s.tableName,
		Key:              ddbKey(requestPK(requestID), metaSK()),
		UpdateExpression: aws.String("SET mac_grace_until = :grace"),
		ConditionExpression: aws.String(
			"attribute_exists(pk) AND relay_mode = :serverlessMode AND user_id = :uid AND #state = :pending AND (attribute_not_exists(mobile_escalated) OR mobile_escalated = :false) AND (attribute_not_exists(mac_grace_until) OR mac_grace_until < :nowSec)",
		),
		ExpressionAttributeNames: map[string]string{"#state": "state"},
		ExpressionAttributeValues: map[string]types.AttributeValue{
			":serverlessMode": &types.AttributeValueMemberS{Value: ddbRelayModeServerless},
			":grace":          &types.AttributeValueMemberN{Value: strconv.FormatInt(graceUntil, 10)},
			":uid":            &types.AttributeValueMemberS{Value: userID},
			":pending":        &types.AttributeValueMemberN{Value: strconv.Itoa(int(pb.RequestState_REQUEST_STATE_PENDING))},
			":false":          &types.AttributeValueMemberBOOL{Value: false},
			":nowSec":         &types.AttributeValueMemberN{Value: strconv.FormatInt(nowSec, 10)},
		},
	})
	if err == nil {
		return true, nil
	}
	if isConditionFailed(err) {
		return false, nil
	}
	return false, err
}

func (s *DynamoDBStore) ClearRequestMacGrace(ctx context.Context, userID, requestID string) (bool, error) {
	_, err := s.client.UpdateItem(ctx, &dynamodb.UpdateItemInput{
		TableName:        &s.tableName,
		Key:              ddbKey(requestPK(requestID), metaSK()),
		UpdateExpression: aws.String("SET mac_grace_until = :zero"),
		ConditionExpression: aws.String(
			"attribute_exists(pk) AND relay_mode = :serverlessMode AND user_id = :uid AND #state = :pending AND (attribute_not_exists(mobile_escalated) OR mobile_escalated = :false)",
		),
		ExpressionAttributeNames: map[string]string{"#state": "state"},
		ExpressionAttributeValues: map[string]types.AttributeValue{
			":serverlessMode": &types.AttributeValueMemberS{Value: ddbRelayModeServerless},
			":zero":           &types.AttributeValueMemberN{Value: "0"},
			":uid":            &types.AttributeValueMemberS{Value: userID},
			":pending":        &types.AttributeValueMemberN{Value: strconv.Itoa(int(pb.RequestState_REQUEST_STATE_PENDING))},
			":false":          &types.AttributeValueMemberBOOL{Value: false},
		},
	})
	if err == nil {
		return true, nil
	}
	if isConditionFailed(err) {
		return false, nil
	}
	return false, err
}

func (s *DynamoDBStore) MarkRequestMobileEscalated(ctx context.Context, requestID string) (bool, error) {
	_, err := s.client.UpdateItem(ctx, &dynamodb.UpdateItemInput{
		TableName:        &s.tableName,
		Key:              ddbKey(requestPK(requestID), metaSK()),
		UpdateExpression: aws.String("SET mobile_escalated = :true, apns_retry_at = :zero"),
		ConditionExpression: aws.String(
			"attribute_exists(pk) AND relay_mode = :serverlessMode AND #state = :pending AND (attribute_not_exists(mobile_escalated) OR mobile_escalated = :false)",
		),
		ExpressionAttributeNames: map[string]string{"#state": "state"},
		ExpressionAttributeValues: map[string]types.AttributeValue{
			":serverlessMode": &types.AttributeValueMemberS{Value: ddbRelayModeServerless},
			":true":           &types.AttributeValueMemberBOOL{Value: true},
			":false":          &types.AttributeValueMemberBOOL{Value: false},
			":zero":           &types.AttributeValueMemberN{Value: "0"},
			":pending":        &types.AttributeValueMemberN{Value: strconv.Itoa(int(pb.RequestState_REQUEST_STATE_PENDING))},
		},
	})
	if err == nil {
		return true, nil
	}
	if isConditionFailed(err) {
		return false, nil
	}
	return false, err
}

func (s *DynamoDBStore) SetRequestAPNsRetryAt(ctx context.Context, requestID string, retryAt int64) (bool, error) {
	_, err := s.client.UpdateItem(ctx, &dynamodb.UpdateItemInput{
		TableName:        &s.tableName,
		Key:              ddbKey(requestPK(requestID), metaSK()),
		UpdateExpression: aws.String("SET apns_retry_at = :retryAt"),
		ConditionExpression: aws.String(
			"attribute_exists(pk) AND relay_mode = :serverlessMode AND #state = :pending AND (attribute_not_exists(mobile_escalated) OR mobile_escalated = :false)",
		),
		ExpressionAttributeNames: map[string]string{"#state": "state"},
		ExpressionAttributeValues: map[string]types.AttributeValue{
			":serverlessMode": &types.AttributeValueMemberS{Value: ddbRelayModeServerless},
			":retryAt":        &types.AttributeValueMemberN{Value: strconv.FormatInt(retryAt, 10)},
			":false":          &types.AttributeValueMemberBOOL{Value: false},
			":pending":        &types.AttributeValueMemberN{Value: strconv.Itoa(int(pb.RequestState_REQUEST_STATE_PENDING))},
		},
	})
	if err == nil {
		return true, nil
	}
	if isConditionFailed(err) {
		return false, nil
	}
	return false, err
}

func (s *DynamoDBStore) UpdateRequestScheduledFireAt(ctx context.Context, requestID string, fireAt, evalTime int64) error {
	_, err := s.client.UpdateItem(ctx, &dynamodb.UpdateItemInput{
		TableName:        &s.tableName,
		Key:              ddbKey(requestPK(requestID), metaSK()),
		UpdateExpression: aws.String("SET scheduled_fire_at = :fireAt"),
		ConditionExpression: aws.String(
			"attribute_exists(pk) AND relay_mode = :serverlessMode AND (#state = :pending OR #state = :snoozed OR #state = :inProgress) AND (attribute_not_exists(scheduled_fire_at) OR scheduled_fire_at = :zero OR scheduled_fire_at > :fireAt OR scheduled_fire_at <= :evalSec)",
		),
		ExpressionAttributeNames: map[string]string{"#state": "state"},
		ExpressionAttributeValues: map[string]types.AttributeValue{
			":serverlessMode": &types.AttributeValueMemberS{Value: ddbRelayModeServerless},
			":fireAt":         &types.AttributeValueMemberN{Value: strconv.FormatInt(fireAt, 10)},
			":evalSec":        &types.AttributeValueMemberN{Value: strconv.FormatInt(evalTime, 10)},
			":zero":           &types.AttributeValueMemberN{Value: "0"},
			":pending":        &types.AttributeValueMemberN{Value: strconv.Itoa(int(pb.RequestState_REQUEST_STATE_PENDING))},
			":snoozed":        &types.AttributeValueMemberN{Value: strconv.Itoa(int(pb.RequestState_REQUEST_STATE_SNOOZED))},
			":inProgress":     &types.AttributeValueMemberN{Value: strconv.Itoa(int(pb.RequestState_REQUEST_STATE_IN_PROGRESS))},
		},
	})
	if err == nil || isConditionFailed(err) {
		return nil
	}
	return err
}

func (s *DynamoDBStore) PutWSConn(ctx context.Context, conn *WSConnRecord) error {
	item := ddbWSConnItem{
		PK:         wsConnPK(conn.ConnID),
		SK:         metaSK(),
		EntityType: ddbEntityWSConn,
		ConnID:     conn.ConnID,
		Role:       string(conn.Role),
		UserID:     conn.UserID,
		DeviceID:   conn.DeviceID,
		HostID:     conn.HostID,
		RequestID:  conn.RequestID,
		Attempt:    conn.Attempt,
		TTL:        conn.ExpiresAt.Unix(),
	}
	av, err := attributevalue.MarshalMap(item)
	if err != nil {
		return err
	}
	_, err = s.client.PutItem(ctx, &dynamodb.PutItemInput{
		TableName: &s.tableName,
		Item:      av,
	})
	return err
}

func (s *DynamoDBStore) GetWSConn(ctx context.Context, connID string) (*WSConnRecord, error) {
	out, err := s.client.GetItem(ctx, &dynamodb.GetItemInput{
		TableName:      &s.tableName,
		Key:            ddbKey(wsConnPK(connID), metaSK()),
		ConsistentRead: aws.Bool(true),
	})
	if err != nil {
		return nil, err
	}
	if len(out.Item) == 0 {
		return nil, ErrNotFound
	}
	var item ddbWSConnItem
	if err := attributevalue.UnmarshalMap(out.Item, &item); err != nil {
		return nil, err
	}
	return &WSConnRecord{
		ConnID:    item.ConnID,
		Role:      WSRole(item.Role),
		UserID:    item.UserID,
		DeviceID:  item.DeviceID,
		HostID:    item.HostID,
		RequestID: item.RequestID,
		Attempt:   item.Attempt,
		ExpiresAt: time.Unix(item.TTL, 0).UTC(),
	}, nil
}

func (s *DynamoDBStore) DeleteWSConn(ctx context.Context, connID string) error {
	_, err := s.client.DeleteItem(ctx, &dynamodb.DeleteItemInput{
		TableName: &s.tableName,
		Key:       ddbKey(wsConnPK(connID), metaSK()),
	})
	return err
}

func (s *DynamoDBStore) PutWSMac(ctx context.Context, mac *WSMacRecord) error {
	item := ddbWSMacItem{
		PK:             userPK(mac.UserID),
		SK:             wsMacSK(mac.DeviceID, mac.ConnID),
		EntityType:     ddbEntityWSMac,
		UserID:         mac.UserID,
		DeviceID:       mac.DeviceID,
		ConnID:         mac.ConnID,
		PresenceStatus: int32(mac.Status),
		TTL:            mac.ExpiresAt.Unix(),
	}
	av, err := attributevalue.MarshalMap(item)
	if err != nil {
		return err
	}
	_, err = s.client.PutItem(ctx, &dynamodb.PutItemInput{
		TableName: &s.tableName,
		Item:      av,
	})
	return err
}

func (s *DynamoDBStore) ListWSMacs(ctx context.Context, userID string, now time.Time) ([]*WSMacRecord, error) {
	items, err := s.queryAll(ctx, &dynamodb.QueryInput{
		TableName:              &s.tableName,
		KeyConditionExpression: aws.String("pk = :pk AND begins_with(sk, :prefix)"),
		ConsistentRead:         aws.Bool(true),
		ExpressionAttributeValues: map[string]types.AttributeValue{
			":pk":     &types.AttributeValueMemberS{Value: userPK(userID)},
			":prefix": &types.AttributeValueMemberS{Value: "WSMAC#"},
		},
	})
	if err != nil {
		return nil, err
	}
	nowSec := now.Unix()
	var out []*WSMacRecord
	for _, raw := range items {
		var item ddbWSMacItem
		if err := attributevalue.UnmarshalMap(raw, &item); err != nil {
			return nil, err
		}
		if item.TTL <= nowSec {
			continue
		}
		out = append(out, &WSMacRecord{
			UserID:    item.UserID,
			DeviceID:  item.DeviceID,
			ConnID:    item.ConnID,
			Status:    pb.MacPresenceStatus(item.PresenceStatus),
			ExpiresAt: time.Unix(item.TTL, 0).UTC(),
		})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].DeviceID != out[j].DeviceID {
			return out[i].DeviceID < out[j].DeviceID
		}
		return out[i].ConnID < out[j].ConnID
	})
	return out, nil
}

func (s *DynamoDBStore) DeleteWSMac(ctx context.Context, userID, deviceID, connID string) error {
	_, err := s.client.DeleteItem(ctx, &dynamodb.DeleteItemInput{
		TableName: &s.tableName,
		Key:       ddbKey(userPK(userID), wsMacSK(deviceID, connID)),
	})
	return err
}

func (s *DynamoDBStore) DeleteWSMacsByDevice(ctx context.Context, userID, deviceID string) ([]*WSMacRecord, error) {
	items, err := s.queryAll(ctx, &dynamodb.QueryInput{
		TableName:              &s.tableName,
		KeyConditionExpression: aws.String("pk = :pk AND begins_with(sk, :prefix)"),
		ConsistentRead:         aws.Bool(true),
		ExpressionAttributeValues: map[string]types.AttributeValue{
			":pk":     &types.AttributeValueMemberS{Value: userPK(userID)},
			":prefix": &types.AttributeValueMemberS{Value: wsMacDevicePrefix(deviceID)},
		},
	})
	if err != nil {
		return nil, err
	}
	if len(items) == 0 {
		return nil, nil
	}
	keys := make([]map[string]types.AttributeValue, 0, len(items))
	out := make([]*WSMacRecord, 0, len(items))
	for _, raw := range items {
		var item ddbWSMacItem
		if err := attributevalue.UnmarshalMap(raw, &item); err != nil {
			return nil, err
		}
		keys = append(keys, ddbKey(item.PK, item.SK))
		out = append(out, &WSMacRecord{
			UserID:    item.UserID,
			DeviceID:  item.DeviceID,
			ConnID:    item.ConnID,
			Status:    pb.MacPresenceStatus(item.PresenceStatus),
			ExpiresAt: time.Unix(item.TTL, 0).UTC(),
		})
	}
	if err := s.batchDeleteKeys(ctx, keys); err != nil {
		return nil, err
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ConnID < out[j].ConnID })
	return out, nil
}

func (s *DynamoDBStore) GetAPNsJWT(ctx context.Context) (*APNsJWTRecord, error) {
	out, err := s.client.GetItem(ctx, &dynamodb.GetItemInput{
		TableName:      &s.tableName,
		Key:            ddbKey(apnsJWTPK(), metaSK()),
		ConsistentRead: aws.Bool(true),
	})
	if err != nil {
		return nil, err
	}
	if len(out.Item) == 0 {
		return nil, ErrNotFound
	}
	var item ddbAPNsJWTItem
	if err := attributevalue.UnmarshalMap(out.Item, &item); err != nil {
		return nil, err
	}
	return &APNsJWTRecord{
		JWT:      item.JWT,
		IssuedAt: secNSToTime(item.IssuedAt, item.IssuedAtNS),
	}, nil
}

func (s *DynamoDBStore) PutAPNsJWT(ctx context.Context, prevIssuedAt time.Time, rec *APNsJWTRecord) (bool, error) {
	sec, ns := timeToSecNS(rec.IssuedAt)
	item := ddbAPNsJWTItem{
		PK:         apnsJWTPK(),
		SK:         metaSK(),
		EntityType: ddbEntityAPNsJWT,
		JWT:        rec.JWT,
		IssuedAt:   sec,
		IssuedAtNS: ns,
		TTL:        rec.IssuedAt.Add(55 * time.Minute).Unix(),
	}
	av, err := attributevalue.MarshalMap(item)
	if err != nil {
		return false, err
	}
	input := &dynamodb.PutItemInput{
		TableName: &s.tableName,
		Item:      av,
	}
	if prevIssuedAt.IsZero() {
		input.ConditionExpression = aws.String("attribute_not_exists(pk)")
	} else {
		_, prevNS := timeToSecNS(prevIssuedAt)
		input.ConditionExpression = aws.String("attribute_not_exists(pk) OR issued_at_ns = :prevNS")
		input.ExpressionAttributeValues = map[string]types.AttributeValue{
			":prevNS": &types.AttributeValueMemberN{Value: strconv.FormatInt(prevNS, 10)},
		}
	}
	_, err = s.client.PutItem(ctx, input)
	if err == nil {
		return true, nil
	}
	if isConditionFailed(err) {
		return false, nil
	}
	return false, err
}

func unmarshalRequestOutput(attrs map[string]types.AttributeValue) (*pb.AuthRequestRecord, error) {
	var item ddbRequestItem
	if err := attributevalue.UnmarshalMap(attrs, &item); err != nil {
		return nil, err
	}
	return item.toAuthRequestRecord(), nil
}

func unmarshalRequestMetaOutput(attrs map[string]types.AttributeValue) (*RequestMeta, error) {
	var item ddbRequestItem
	if err := attributevalue.UnmarshalMap(attrs, &item); err != nil {
		return nil, err
	}
	return item.toRequestMeta(), nil
}

func (s *DynamoDBStore) queryAll(ctx context.Context, input *dynamodb.QueryInput) ([]map[string]types.AttributeValue, error) {
	var all []map[string]types.AttributeValue
	cur := *input
	for {
		out, err := s.client.Query(ctx, &cur)
		if err != nil {
			return nil, err
		}
		all = append(all, out.Items...)
		if len(out.LastEvaluatedKey) == 0 {
			break
		}
		cur.ExclusiveStartKey = out.LastEvaluatedKey
	}
	return all, nil
}

func (s *DynamoDBStore) batchDeleteKeys(ctx context.Context, keys []map[string]types.AttributeValue) error {
	if len(keys) == 0 {
		return nil
	}
	for start := 0; start < len(keys); start += 25 {
		end := start + 25
		if end > len(keys) {
			end = len(keys)
		}
		reqs := make([]types.WriteRequest, 0, end-start)
		for _, k := range keys[start:end] {
			reqs = append(reqs, types.WriteRequest{
				DeleteRequest: &types.DeleteRequest{Key: k},
			})
		}
		pending := map[string][]types.WriteRequest{s.tableName: reqs}
		for attempt := 0; len(pending[s.tableName]) > 0; attempt++ {
			out, err := s.client.BatchWriteItem(ctx, &dynamodb.BatchWriteItemInput{
				RequestItems: pending,
			})
			if err != nil {
				return err
			}
			pending = out.UnprocessedItems
			if len(pending[s.tableName]) == 0 {
				break
			}
			if attempt >= maxBatchAttempts {
				return errors.New("dynamodb BatchWriteItem exceeded max unprocessed retries")
			}
			if err := backoffWithJitter(ctx, attempt); err != nil {
				return err
			}
		}
	}
	return nil
}

func backoffWithJitter(ctx context.Context, attempt int) error {
	if attempt < 0 {
		attempt = 0
	}
	shift := attempt
	if shift > 6 {
		shift = 6
	}
	base := 10 * time.Millisecond
	maxDelay := 250 * time.Millisecond
	ceiling := base << shift
	if ceiling > maxDelay {
		ceiling = maxDelay
	}
	half := ceiling / 2
	jitter := time.Duration(0)
	if half > 0 {
		var b [8]byte
		if _, err := rand.Read(b[:]); err == nil {
			v := binary.LittleEndian.Uint64(b[:])
			jitter = time.Duration(v % uint64(half))
		}
	}
	delay := half + jitter
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

func attrString(av types.AttributeValue) string {
	s, ok := av.(*types.AttributeValueMemberS)
	if !ok {
		return ""
	}
	return s.Value
}
