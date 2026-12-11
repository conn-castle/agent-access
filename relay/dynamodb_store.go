package relay

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"fmt"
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
)

const (
	ddbGSI1Name = "GSI1"
	ddbGSI2Name = "GSI2"
	ddbGSI3Name = "GSI3"

	ddbNonTerminalRequestsPK = "REQ_STATE#NONTERMINAL"
	ddbEntityAccount         = "ACCOUNT"
	ddbEntityAppleSub        = "APPLE_SUB"
	ddbEntityOrigTx          = "ORIG_TX"
	ddbEntityToken           = "TOKEN"
	ddbEntityDevice          = "DEVICE"
	ddbEntityHost            = "HOST"
	ddbEntityPairing         = "PAIRING"
	ddbEntityRequest         = "REQUEST"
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
	PK           string `dynamodbav:"pk"`
	SK           string `dynamodbav:"sk"`
	GSI1PK       string `dynamodbav:"gsi1_pk"`
	GSI1SK       string `dynamodbav:"gsi1_sk"`
	EntityType   string `dynamodbav:"entity_type"`
	OriginalTxID string `dynamodbav:"original_tx_id"`
	UserID       string `dynamodbav:"user_id"`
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
	PK          string `dynamodbav:"pk"`
	SK          string `dynamodbav:"sk"`
	GSI2PK      string `dynamodbav:"gsi2_pk"`
	GSI2SK      string `dynamodbav:"gsi2_sk"`
	EntityType  string `dynamodbav:"entity_type"`
	DeviceID    string `dynamodbav:"device_id"`
	UserID      string `dynamodbav:"user_id"`
	Name        string `dynamodbav:"name"`
	Platform    int32  `dynamodbav:"platform"`
	APNSToken   string `dynamodbav:"apns_token,omitempty"`
	CreatedAt   int64  `dynamodbav:"created_at"`
	CreatedAtNS int64  `dynamodbav:"created_at_ns"`
}

type ddbHostItem struct {
	PK          string `dynamodbav:"pk"`
	SK          string `dynamodbav:"sk"`
	EntityType  string `dynamodbav:"entity_type"`
	HostID      string `dynamodbav:"host_id"`
	UserID      string `dynamodbav:"user_id"`
	Name        string `dynamodbav:"name"`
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
	Approved         bool   `dynamodbav:"approved"`
	HostID           string `dynamodbav:"host_id,omitempty"`
	HPKEEnc          []byte `dynamodbav:"hpke_enc,omitempty"`
	HPKECiphertext   []byte `dynamodbav:"hpke_ciphertext,omitempty"`
}

type ddbRequestItem struct {
	PK                string  `dynamodbav:"pk"`
	SK                string  `dynamodbav:"sk"`
	GSI1PK            string  `dynamodbav:"gsi1_pk,omitempty"`
	GSI1SK            string  `dynamodbav:"gsi1_sk,omitempty"`
	GSI2PK            string  `dynamodbav:"gsi2_pk,omitempty"`
	GSI2SK            string  `dynamodbav:"gsi2_sk,omitempty"`
	GSI3PK            string  `dynamodbav:"gsi3_pk"`
	GSI3SK            string  `dynamodbav:"gsi3_sk"`
	EntityType        string  `dynamodbav:"entity_type"`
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
	ReadyAtNS         int64   `dynamodbav:"ready_at_ns,omitempty"`
	PayloadPresent    bool    `dynamodbav:"payload_present,omitempty"`
	PayloadVersion    uint32  `dynamodbav:"payload_version,omitempty"`
	PayloadSeq        uint64  `dynamodbav:"payload_seq,omitempty"`
	PayloadCiphertext []byte  `dynamodbav:"payload_ciphertext,omitempty"`
}

func userPK(userID string) string        { return "USER#" + userID }
func accountSK() string                  { return "ACCOUNT" }
func appleSubPK(sub string) string       { return "APPLE_SUB#" + sub }
func origTxPK(txID string) string        { return "ORIG_TX#" + txID }
func tokenPK(tokHex string) string       { return "TOKEN#" + tokHex }
func deviceSK(deviceID string) string    { return "DEVICE#" + deviceID }
func hostSK(hostID string) string        { return "HOST#" + hostID }
func pairingPK(lookupID string) string   { return "PAIRING#" + lookupID }
func requestPK(requestID string) string  { return "REQ#" + requestID }
func metaSK() string                     { return "META" }
func userActiveReqsPK(uid string) string { return "USER#" + uid + "#ACTIVE_REQS" }
func userAllReqsPK(uid string) string    { return "USER#" + uid + "#REQS" }
func deviceGSI2PK(devID string) string   { return "DEVICE#" + devID }
func requestSortSK(createdAt int64, id string) string {
	return fmt.Sprintf("%020d#%s", createdAt, id)
}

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
	return &StoredDevice{
		ID:        item.DeviceID,
		UserID:    item.UserID,
		Name:      item.Name,
		Platform:  pb.DevicePlatform(item.Platform),
		APNSToken: item.APNSToken,
		CreatedAt: secNSToTime(item.CreatedAt, item.CreatedAtNS),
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
		ID:             rec.Id,
		UserID:         rec.UserId,
		HostID:         rec.HostId,
		State:          int32(rec.State),
		CreatedAt:      rec.CreatedAt,
		TriggerAt:      rec.TriggerAt,
		EscalateAt:     rec.EscalateAt,
		ExpiresAt:      rec.ExpiresAt,
		TTL:            rec.ExpiresAt,
		ActiveDeviceID: rec.ActiveDeviceId,
		Attempt:        rec.Attempt,
		SnoozeUntil:    rec.SnoozeUntil,
	}
	if !protocol.IsTerminalState(rec.State) {
		item.GSI1PK = ddbNonTerminalRequestsPK
		item.GSI1SK = requestSortSK(rec.CreatedAt, rec.Id)
		item.GSI2PK = userActiveReqsPK(rec.UserId)
		item.GSI2SK = requestSortSK(rec.CreatedAt, rec.Id)
	}
	if rec.Payload != nil {
		item.PayloadPresent = true
		item.PayloadVersion = rec.Payload.Version
		item.PayloadSeq = rec.Payload.Seq
		item.PayloadCiphertext = bytes.Clone(rec.Payload.Ciphertext)
	}
	return item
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
		rec.Payload = &pb.EncryptedEnvelope{
			Version:    item.PayloadVersion,
			Seq:        item.PayloadSeq,
			Ciphertext: bytes.Clone(item.PayloadCiphertext),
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
	return &item, nil
}

func (s *DynamoDBStore) EnsureAccount(ctx context.Context, userID string, entitledUntil time.Time, now time.Time) error {
	euSec, euNS := timeToSecNS(entitledUntil)
	nowSec, nowNS := timeToSecNS(now)

	for attempt := 0; attempt < 5; attempt++ {
		existing, err := s.getAccountItem(ctx, userID)
		if errors.Is(err, ErrNotFound) {
			item := ddbAccountItem{
				PK:              userPK(userID),
				SK:              accountSK(),
				EntityType:      ddbEntityAccount,
				UserID:          userID,
				EntitledUntil:   euSec,
				EntitledUntilNS: euNS,
				CreatedAt:       nowSec,
				CreatedAtNS:     nowNS,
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
		if !existingUntil.Equal(entitledUntil) {
			lastRequeried = 0
		}
		_, err = s.client.UpdateItem(ctx, &dynamodb.UpdateItemInput{
			TableName:           &s.tableName,
			Key:                 ddbKey(userPK(userID), accountSK()),
			UpdateExpression:    aws.String("SET entitled_until = :eu, entitled_until_ns = :euns, last_requeried_until = :lru"),
			ConditionExpression: aws.String("attribute_exists(pk)"),
			ExpressionAttributeValues: map[string]types.AttributeValue{
				":eu":   &types.AttributeValueMemberN{Value: strconv.FormatInt(euSec, 10)},
				":euns": &types.AttributeValueMemberN{Value: strconv.FormatInt(euNS, 10)},
				":lru":  &types.AttributeValueMemberN{Value: strconv.FormatInt(lastRequeried, 10)},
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
		if !existingUntil.Equal(entitledUntil) {
			lastRequeried = 0
		}
		_, err = s.client.UpdateItem(ctx, &dynamodb.UpdateItemInput{
			TableName:           &s.tableName,
			Key:                 ddbKey(userPK(userID), accountSK()),
			UpdateExpression:    aws.String("SET entitled_until = :eu, entitled_until_ns = :euns, last_requeried_until = :lru"),
			ConditionExpression: aws.String("attribute_exists(pk) AND entitled_until_ns = :curNS"),
			ExpressionAttributeValues: map[string]types.AttributeValue{
				":eu":    &types.AttributeValueMemberN{Value: strconv.FormatInt(euSec, 10)},
				":euns":  &types.AttributeValueMemberN{Value: strconv.FormatInt(euNS, 10)},
				":lru":   &types.AttributeValueMemberN{Value: strconv.FormatInt(lastRequeried, 10)},
				":curNS": &types.AttributeValueMemberN{Value: strconv.FormatInt(existing.EntitledUntilNS, 10)},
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
	acct, err := s.getAccountItem(ctx, userID)
	if err != nil {
		return err
	}

	var toDelete []map[string]types.AttributeValue

	// 1. All items under USER#<userID> (ACCOUNT, DEVICE#*, HOST#*).
	userItems, err := s.queryAll(ctx, &dynamodb.QueryInput{
		TableName:              &s.tableName,
		KeyConditionExpression: aws.String("pk = :pk"),
		ExpressionAttributeValues: map[string]types.AttributeValue{
			":pk": &types.AttributeValueMemberS{Value: userPK(userID)},
		},
	})
	if err != nil {
		return err
	}
	for _, raw := range userItems {
		toDelete = append(toDelete, ddbKey(attrString(raw["pk"]), attrString(raw["sk"])))
	}

	// 2. All TOKEN#* and ORIG_TX#* owned by userID via GSI1.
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
	for _, raw := range gsi1Items {
		entity := attrString(raw["entity_type"])
		if entity == ddbEntityOrigTx {
			// Conditionally delete ORIG_TX only if still bound to this user.
			_, delErr := s.client.DeleteItem(ctx, &dynamodb.DeleteItemInput{
				TableName:           &s.tableName,
				Key:                 ddbKey(attrString(raw["pk"]), attrString(raw["sk"])),
				ConditionExpression: aws.String("user_id = :uid"),
				ExpressionAttributeValues: map[string]types.AttributeValue{
					":uid": &types.AttributeValueMemberS{Value: userID},
				},
			})
			if delErr != nil && !isConditionFailed(delErr) {
				return delErr
			}
			continue
		}
		toDelete = append(toDelete, ddbKey(attrString(raw["pk"]), attrString(raw["sk"])))
	}

	// 3. All REQ#* owned by userID via GSI3.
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
	for _, raw := range reqItems {
		toDelete = append(toDelete, ddbKey(attrString(raw["pk"]), attrString(raw["sk"])))
	}

	// 4. Apple subject mapping if present.
	if acct.AppleSubject != "" {
		_, delErr := s.client.DeleteItem(ctx, &dynamodb.DeleteItemInput{
			TableName:           &s.tableName,
			Key:                 ddbKey(appleSubPK(acct.AppleSubject), metaSK()),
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

	var userID string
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
	}

	nowSec, nowNS := timeToSecNS(now)
	if userID == "" || acct == nil {
		for attempt := 0; attempt < 5; attempt++ {
			candidate, err := newUUIDv4()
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
				PK:           userPK(candidate),
				SK:           accountSK(),
				EntityType:   ddbEntityAccount,
				UserID:       candidate,
				AppleSubject: appleSubject,
				CreatedAt:    nowSec,
				CreatedAtNS:  nowNS,
			}
			acctAV, err := attributevalue.MarshalMap(acctStruct)
			if err != nil {
				return "", nil, "", nil, err
			}

			_, err = s.client.TransactWriteItems(ctx, &dynamodb.TransactWriteItemsInput{
				TransactItems: []types.TransactWriteItem{
					{
						Put: &types.Put{
							TableName:           &s.tableName,
							Item:                subAV,
							ConditionExpression: aws.String("attribute_not_exists(pk)"),
						},
					},
					{
						Put: &types.Put{
							TableName:           &s.tableName,
							Item:                acctAV,
							ConditionExpression: aws.String("attribute_not_exists(pk)"),
						},
					},
				},
			})
			if err == nil {
				userID = candidate
				acct = &acctStruct
				break
			}
			tce, ok := isTransactionCanceled(err)
			if !ok {
				return "", nil, "", nil, err
			}
			if reasonIsConditionFailed(tce, 0) {
				// Concurrent first sign-in created the canonical apple_subject mapping.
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
				}
				continue
			}
			if reasonIsConditionFailed(tce, 1) {
				// Candidate UUID collision; retry with a new UUID.
				continue
			}
			return "", nil, "", nil, err
		}
		if userID == "" || acct == nil {
			return "", nil, "", nil, ErrConflict
		}
	}

	tokHex := tokenKey(tokenHash)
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

func (s *DynamoDBStore) VerifyOrRestoreEntitlement(
	ctx context.Context,
	userID, originalTxID, appAccountToken string,
	entitledUntil time.Time,
	allowTransfer bool,
	now time.Time,
) (*pb.EntitlementStatus, error) {
	if strings.TrimSpace(originalTxID) == "" {
		return nil, ErrInvalidState
	}
	appAccountToken = strings.TrimSpace(appAccountToken)

	for attempt := 0; attempt < 5; attempt++ {
		acct, err := s.getAccountItem(ctx, userID)
		if err != nil {
			return nil, err
		}

		txOut, err := s.client.GetItem(ctx, &dynamodb.GetItemInput{
			TableName:      &s.tableName,
			Key:            ddbKey(origTxPK(originalTxID), metaSK()),
			ConsistentRead: aws.Bool(true),
		})
		if err != nil {
			return nil, err
		}

		var boundUserID string
		bound := len(txOut.Item) > 0
		if bound {
			var txItem ddbOrigTxItem
			if err := attributevalue.UnmarshalMap(txOut.Item, &txItem); err != nil {
				return nil, err
			}
			boundUserID = txItem.UserID
		}

		if !allowTransfer {
			if bound && boundUserID != userID {
				return nil, ErrConflict
			}
			if appAccountToken != "" && !strings.EqualFold(appAccountToken, userID) {
				if !bound || boundUserID != userID {
					return nil, ErrConflict
				}
			}
		}

		curEntitled := secNSToTime(acct.EntitledUntil, acct.EntitledUntilNS)
		newEntitled := curEntitled
		newLastRequeried := acct.LastRequeriedUntil
		if entitledUntil.After(curEntitled) {
			newEntitled = entitledUntil
			newLastRequeried = 0
		}
		newSec, newNS := timeToSecNS(newEntitled)

		var txItems []types.TransactWriteItem
		if !bound {
			txAV, err := attributevalue.MarshalMap(ddbOrigTxItem{
				PK:           origTxPK(originalTxID),
				SK:           metaSK(),
				GSI1PK:       userPK(userID),
				GSI1SK:       origTxPK(originalTxID),
				EntityType:   ddbEntityOrigTx,
				OriginalTxID: originalTxID,
				UserID:       userID,
			})
			if err != nil {
				return nil, err
			}
			txItems = append(txItems, types.TransactWriteItem{
				Put: &types.Put{
					TableName:           &s.tableName,
					Item:                txAV,
					ConditionExpression: aws.String("attribute_not_exists(pk)"),
				},
			})
		} else if boundUserID == userID {
			txItems = append(txItems, types.TransactWriteItem{
				ConditionCheck: &types.ConditionCheck{
					TableName:           &s.tableName,
					Key:                 ddbKey(origTxPK(originalTxID), metaSK()),
					ConditionExpression: aws.String("user_id = :uid"),
					ExpressionAttributeValues: map[string]types.AttributeValue{
						":uid": &types.AttributeValueMemberS{Value: userID},
					},
				},
			})
		} else {
			// allowTransfer == true && boundUserID != userID
			txItems = append(txItems, types.TransactWriteItem{
				Update: &types.Update{
					TableName:           &s.tableName,
					Key:                 ddbKey(origTxPK(originalTxID), metaSK()),
					UpdateExpression:    aws.String("SET user_id = :newUID, gsi1_pk = :newGSI1"),
					ConditionExpression: aws.String("user_id = :oldUID"),
					ExpressionAttributeValues: map[string]types.AttributeValue{
						":newUID":  &types.AttributeValueMemberS{Value: userID},
						":newGSI1": &types.AttributeValueMemberS{Value: userPK(userID)},
						":oldUID":  &types.AttributeValueMemberS{Value: boundUserID},
					},
				},
			})
			priorAcct, priorErr := s.getAccountItem(ctx, boundUserID)
			if priorErr != nil && !errors.Is(priorErr, ErrNotFound) {
				return nil, priorErr
			}
			if priorAcct != nil {
				txItems = append(txItems, types.TransactWriteItem{
					Update: &types.Update{
						TableName:           &s.tableName,
						Key:                 ddbKey(userPK(boundUserID), accountSK()),
						UpdateExpression:    aws.String("SET entitled_until = :zero, entitled_until_ns = :zero, last_requeried_until = :zero, last_requery_at = :zero, last_requery_at_ns = :zero REMOVE original_tx_id"),
						ConditionExpression: aws.String("attribute_exists(pk)"),
						ExpressionAttributeValues: map[string]types.AttributeValue{
							":zero": &types.AttributeValueMemberN{Value: "0"},
						},
					},
				})
			}
		}

		txItems = append(txItems, types.TransactWriteItem{
			Update: &types.Update{
				TableName:           &s.tableName,
				Key:                 ddbKey(userPK(userID), accountSK()),
				UpdateExpression:    aws.String("SET original_tx_id = :txid, entitled_until = :eu, entitled_until_ns = :euns, last_requeried_until = :lru"),
				ConditionExpression: aws.String("attribute_exists(pk) AND entitled_until_ns = :curEUNS"),
				ExpressionAttributeValues: map[string]types.AttributeValue{
					":txid":    &types.AttributeValueMemberS{Value: originalTxID},
					":eu":      &types.AttributeValueMemberN{Value: strconv.FormatInt(newSec, 10)},
					":euns":    &types.AttributeValueMemberN{Value: strconv.FormatInt(newNS, 10)},
					":lru":     &types.AttributeValueMemberN{Value: strconv.FormatInt(newLastRequeried, 10)},
					":curEUNS": &types.AttributeValueMemberN{Value: strconv.FormatInt(acct.EntitledUntilNS, 10)},
				},
			},
		})

		_, err = s.client.TransactWriteItems(ctx, &dynamodb.TransactWriteItemsInput{
			TransactItems: txItems,
		})
		if err == nil {
			return entitlementStatus(newEntitled, now), nil
		}
		if _, ok := isTransactionCanceled(err); ok {
			continue
		}
		return nil, err
	}
	return nil, ErrConflict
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
	if acct.OriginalTxID != "" {
		return acct.OriginalTxID, nil
	}
	items, err := s.queryAll(ctx, &dynamodb.QueryInput{
		TableName:              &s.tableName,
		IndexName:              aws.String(ddbGSI1Name),
		KeyConditionExpression: aws.String("gsi1_pk = :gpk AND begins_with(gsi1_sk, :prefix)"),
		ExpressionAttributeValues: map[string]types.AttributeValue{
			":gpk":    &types.AttributeValueMemberS{Value: userPK(userID)},
			":prefix": &types.AttributeValueMemberS{Value: "ORIG_TX#"},
		},
	})
	if err != nil {
		return "", err
	}
	for _, raw := range items {
		if txID := attrString(raw["original_tx_id"]); txID != "" {
			return txID, nil
		}
	}
	return "", nil
}

func (s *DynamoDBStore) TryClaimEntitlementRequery(ctx context.Context, userID string, expiredUntil time.Time, now time.Time) (bool, error) {
	expiredUnix := expiredUntil.Unix()
	if expiredUnix <= 0 {
		if _, err := s.getAccountItem(ctx, userID); err != nil {
			return false, err
		}
		return false, nil
	}
	nowSec, nowNS := timeToSecNS(now)
	_, err := s.client.UpdateItem(ctx, &dynamodb.UpdateItemInput{
		TableName:           &s.tableName,
		Key:                 ddbKey(userPK(userID), accountSK()),
		UpdateExpression:    aws.String("SET last_requeried_until = :expUnix, last_requery_at = :nowSec, last_requery_at_ns = :nowNS"),
		ConditionExpression: aws.String("attribute_exists(pk) AND entitled_until = :expUnix AND entitled_until_ns <= :nowNS AND last_requeried_until <> :expUnix"),
		ExpressionAttributeValues: map[string]types.AttributeValue{
			":expUnix": &types.AttributeValueMemberN{Value: strconv.FormatInt(expiredUnix, 10)},
			":nowSec":  &types.AttributeValueMemberN{Value: strconv.FormatInt(nowSec, 10)},
			":nowNS":   &types.AttributeValueMemberN{Value: strconv.FormatInt(nowNS, 10)},
		},
	})
	if err == nil {
		return true, nil
	}
	if !isConditionFailed(err) {
		return false, err
	}
	if _, getErr := s.getAccountItem(ctx, userID); getErr != nil {
		return false, getErr
	}
	return false, nil
}

func (s *DynamoDBStore) ApplyEntitlementUpdate(ctx context.Context, userID, originalTxID string, entitledUntil time.Time, revoked bool, now time.Time) (*pb.EntitlementStatus, error) {
	originalTxID = strings.TrimSpace(originalTxID)
	if userID == "" && originalTxID == "" {
		return nil, ErrInvalidState
	}

	if userID == "" {
		txOut, err := s.client.GetItem(ctx, &dynamodb.GetItemInput{
			TableName:      &s.tableName,
			Key:            ddbKey(origTxPK(originalTxID), metaSK()),
			ConsistentRead: aws.Bool(true),
		})
		if err != nil {
			return nil, err
		}
		if len(txOut.Item) == 0 {
			return nil, ErrNotFound
		}
		var txItem ddbOrigTxItem
		if err := attributevalue.UnmarshalMap(txOut.Item, &txItem); err != nil {
			return nil, err
		}
		userID = txItem.UserID
	}

	for attempt := 0; attempt < 5; attempt++ {
		acct, err := s.getAccountItem(ctx, userID)
		if err != nil {
			return nil, err
		}

		var txItems []types.TransactWriteItem
		setOrigTxOnAcct := acct.OriginalTxID
		if originalTxID != "" {
			txOut, err := s.client.GetItem(ctx, &dynamodb.GetItemInput{
				TableName:      &s.tableName,
				Key:            ddbKey(origTxPK(originalTxID), metaSK()),
				ConsistentRead: aws.Bool(true),
			})
			if err != nil {
				return nil, err
			}
			if len(txOut.Item) > 0 {
				var txItem ddbOrigTxItem
				if err := attributevalue.UnmarshalMap(txOut.Item, &txItem); err != nil {
					return nil, err
				}
				if txItem.UserID != userID {
					return nil, ErrConflict
				}
				txItems = append(txItems, types.TransactWriteItem{
					ConditionCheck: &types.ConditionCheck{
						TableName:           &s.tableName,
						Key:                 ddbKey(origTxPK(originalTxID), metaSK()),
						ConditionExpression: aws.String("user_id = :uid"),
						ExpressionAttributeValues: map[string]types.AttributeValue{
							":uid": &types.AttributeValueMemberS{Value: userID},
						},
					},
				})
			} else {
				txAV, err := attributevalue.MarshalMap(ddbOrigTxItem{
					PK:           origTxPK(originalTxID),
					SK:           metaSK(),
					GSI1PK:       userPK(userID),
					GSI1SK:       origTxPK(originalTxID),
					EntityType:   ddbEntityOrigTx,
					OriginalTxID: originalTxID,
					UserID:       userID,
				})
				if err != nil {
					return nil, err
				}
				txItems = append(txItems, types.TransactWriteItem{
					Put: &types.Put{
						TableName:           &s.tableName,
						Item:                txAV,
						ConditionExpression: aws.String("attribute_not_exists(pk)"),
					},
				})
			}
			if setOrigTxOnAcct == "" {
				setOrigTxOnAcct = originalTxID
			}
		}

		var newEntitled time.Time
		newLastRequeried := acct.LastRequeriedUntil
		if revoked {
			newEntitled = time.Time{}
			newLastRequeried = 0
		} else {
			if entitledUntil.Unix() != acct.EntitledUntil {
				newLastRequeried = 0
			}
			newEntitled = entitledUntil
		}
		newSec, newNS := timeToSecNS(newEntitled)

		updateExpr := "SET entitled_until = :eu, entitled_until_ns = :euns, last_requeried_until = :lru"
		exprVals := map[string]types.AttributeValue{
			":eu":      &types.AttributeValueMemberN{Value: strconv.FormatInt(newSec, 10)},
			":euns":    &types.AttributeValueMemberN{Value: strconv.FormatInt(newNS, 10)},
			":lru":     &types.AttributeValueMemberN{Value: strconv.FormatInt(newLastRequeried, 10)},
			":curEUNS": &types.AttributeValueMemberN{Value: strconv.FormatInt(acct.EntitledUntilNS, 10)},
		}
		if setOrigTxOnAcct != "" {
			updateExpr += ", original_tx_id = :txid"
			exprVals[":txid"] = &types.AttributeValueMemberS{Value: setOrigTxOnAcct}
		}

		txItems = append(txItems, types.TransactWriteItem{
			Update: &types.Update{
				TableName:                 &s.tableName,
				Key:                       ddbKey(userPK(userID), accountSK()),
				UpdateExpression:          aws.String(updateExpr),
				ConditionExpression:       aws.String("attribute_exists(pk) AND entitled_until_ns = :curEUNS"),
				ExpressionAttributeValues: exprVals,
			},
		})

		_, err = s.client.TransactWriteItems(ctx, &dynamodb.TransactWriteItemsInput{
			TransactItems: txItems,
		})
		if err == nil {
			return entitlementStatus(newEntitled, now), nil
		}
		if _, ok := isTransactionCanceled(err); ok {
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

	devAV, err := attributevalue.MarshalMap(ddbDeviceItem{
		PK:          userPK(dev.UserID),
		SK:          deviceSK(dev.ID),
		GSI2PK:      deviceGSI2PK(dev.ID),
		GSI2SK:      userPK(dev.UserID),
		EntityType:  ddbEntityDevice,
		DeviceID:    dev.ID,
		UserID:      dev.UserID,
		Name:        dev.Name,
		Platform:    int32(dev.Platform),
		APNSToken:   dev.APNSToken,
		CreatedAt:   createdSec,
		CreatedAtNS: createdNS,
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
				TableName:        &s.tableName,
				Key:              ddbKey(userPK(dev.UserID), deviceSK(oldID)),
				UpdateExpression: aws.String("REMOVE apns_token"),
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

func (s *DynamoDBStore) UpdateDeviceAPNsToken(ctx context.Context, userID, deviceID, apnsToken string) error {
	if strings.TrimSpace(apnsToken) == "" {
		return ErrInvalidState
	}
	if _, err := s.getAccountItem(ctx, userID); err != nil {
		return err
	}
	devs, _, err := s.ListDevicesAndHosts(ctx, userID)
	if err != nil {
		return err
	}
	var targetFound bool
	var clearIDs []string
	for _, d := range devs {
		if d.ID == deviceID {
			targetFound = true
		} else if d.APNSToken == apnsToken {
			clearIDs = append(clearIDs, d.ID)
		}
	}
	if !targetFound {
		return ErrNotFound
	}

	txItems := []types.TransactWriteItem{
		{
			Update: &types.Update{
				TableName:           &s.tableName,
				Key:                 ddbKey(userPK(userID), deviceSK(deviceID)),
				UpdateExpression:    aws.String("SET apns_token = :tok"),
				ConditionExpression: aws.String("attribute_exists(pk)"),
				ExpressionAttributeValues: map[string]types.AttributeValue{
					":tok": &types.AttributeValueMemberS{Value: apnsToken},
				},
			},
		},
	}
	for _, oldID := range clearIDs {
		txItems = append(txItems, types.TransactWriteItem{
			Update: &types.Update{
				TableName:        &s.tableName,
				Key:              ddbKey(userPK(userID), deviceSK(oldID)),
				UpdateExpression: aws.String("REMOVE apns_token"),
			},
		})
	}

	_, err = s.client.TransactWriteItems(ctx, &dynamodb.TransactWriteItemsInput{
		TransactItems: txItems,
	})
	if err == nil {
		return nil
	}
	if tce, ok := isTransactionCanceled(err); ok && reasonIsConditionFailed(tce, 0) {
		return ErrNotFound
	}
	return err
}

func (s *DynamoDBStore) ClearDeviceAPNsToken(ctx context.Context, deviceID string) error {
	items, err := s.queryAll(ctx, &dynamodb.QueryInput{
		TableName:              &s.tableName,
		IndexName:              aws.String(ddbGSI2Name),
		KeyConditionExpression: aws.String("gsi2_pk = :gpk"),
		ExpressionAttributeValues: map[string]types.AttributeValue{
			":gpk": &types.AttributeValueMemberS{Value: deviceGSI2PK(deviceID)},
		},
	})
	if err != nil {
		return err
	}
	for _, raw := range items {
		_, err := s.client.UpdateItem(ctx, &dynamodb.UpdateItemInput{
			TableName:           &s.tableName,
			Key:                 ddbKey(attrString(raw["pk"]), attrString(raw["sk"])),
			UpdateExpression:    aws.String("REMOVE apns_token"),
			ConditionExpression: aws.String("attribute_exists(pk)"),
		})
		if err != nil && !isConditionFailed(err) {
			return err
		}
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
	keys := []map[string]types.AttributeValue{
		ddbKey(userPK(userID), targetSK),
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
	for _, raw := range tokItems {
		var tok ddbTokenItem
		if err := attributevalue.UnmarshalMap(raw, &tok); err != nil {
			return err
		}
		if kind == PrincipalDevice && PrincipalKind(tok.Kind) == PrincipalDevice && tok.DeviceID == targetID {
			keys = append(keys, ddbKey(tok.PK, tok.SK))
		} else if kind == PrincipalHost && PrincipalKind(tok.Kind) == PrincipalHost && tok.HostID == targetID {
			keys = append(keys, ddbKey(tok.PK, tok.SK))
		}
	}
	return s.batchDeleteKeys(ctx, keys)
}

func (s *DynamoDBStore) IsHostActive(ctx context.Context, userID, hostID string) (bool, error) {
	return s.batchCheckActive(ctx, userID, hostSK(hostID))
}

func (s *DynamoDBStore) IsDeviceActive(ctx context.Context, userID, deviceID string) (bool, error) {
	return s.batchCheckActive(ctx, userID, deviceSK(deviceID))
}

func (s *DynamoDBStore) batchCheckActive(ctx context.Context, userID, sk string) (bool, error) {
	pending := []map[string]types.AttributeValue{
		ddbKey(userPK(userID), accountSK()),
		ddbKey(userPK(userID), sk),
	}
	found := 0
	for len(pending) > 0 {
		out, err := s.client.BatchGetItem(ctx, &dynamodb.BatchGetItemInput{
			RequestItems: map[string]types.KeysAndAttributes{
				s.tableName: {
					Keys:           pending,
					ConsistentRead: aws.Bool(true),
				},
			},
		})
		if err != nil {
			return false, err
		}
		found += len(out.Responses[s.tableName])
		if len(out.UnprocessedKeys) == 0 || len(out.UnprocessedKeys[s.tableName].Keys) == 0 {
			break
		}
		pending = out.UnprocessedKeys[s.tableName].Keys
	}
	return found == 2, nil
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

func (s *DynamoDBStore) deletePairingIfExpired(ctx context.Context, lookupID string) error {
	_, err := s.client.DeleteItem(ctx, &dynamodb.DeleteItemInput{
		TableName: &s.tableName,
		Key:       ddbKey(pairingPK(lookupID), metaSK()),
	})
	return err
}

func (s *DynamoDBStore) GetPairingSession(ctx context.Context, lookupID string, now time.Time) (*PairingSession, error) {
	item, err := s.getPairingItem(ctx, lookupID)
	if err != nil {
		return nil, err
	}
	p := item.toPairingSession()
	if !now.Before(p.ExpiresAt) {
		_ = s.deletePairingIfExpired(ctx, lookupID)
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
		_ = s.deletePairingIfExpired(ctx, lookupID)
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
					UpdateExpression:    aws.String("SET approved = :true, host_id = :hid, hpke_enc = :enc, hpke_ciphertext = :ct"),
					ConditionExpression: aws.String("attribute_exists(pk) AND approved = :false AND expires_at_ns > :nowNS"),
					ExpressionAttributeValues: map[string]types.AttributeValue{
						":true":  &types.AttributeValueMemberBOOL{Value: true},
						":false": &types.AttributeValueMemberBOOL{Value: false},
						":hid":   &types.AttributeValueMemberS{Value: host.ID},
						":enc":   &types.AttributeValueMemberB{Value: bytes.Clone(hpkeEnc)},
						":ct":    &types.AttributeValueMemberB{Value: bytes.Clone(hpkeCiphertext)},
						":nowNS": &types.AttributeValueMemberN{Value: strconv.FormatInt(nowNS, 10)},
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
	if reasonIsConditionFailed(tce, 2) {
		cur, getErr := s.getPairingItem(ctx, lookupID)
		if getErr != nil {
			return getErr
		}
		if !now.Before(cur.toPairingSession().ExpiresAt) {
			_ = s.deletePairingIfExpired(ctx, lookupID)
			return ErrExpired
		}
		return ErrConflict
	}
	if reasonIsConditionFailed(tce, 0) || reasonIsConditionFailed(tce, 1) {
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
		_ = s.deletePairingIfExpired(ctx, lookupID)
		return nil, ErrExpired
	}
	if p.Approved {
		// One-time retrieval: conditionally delete once delivered to host.
		_, delErr := s.client.DeleteItem(ctx, &dynamodb.DeleteItemInput{
			TableName:           &s.tableName,
			Key:                 ddbKey(pairingPK(lookupID), metaSK()),
			ConditionExpression: aws.String("approved = :true"),
			ExpressionAttributeValues: map[string]types.AttributeValue{
				":true": &types.AttributeValueMemberBOOL{Value: true},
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

func (s *DynamoDBStore) GetRequest(ctx context.Context, requestID string, now time.Time) (*pb.AuthRequestRecord, error) {
	item, err := s.getRequestItem(ctx, requestID)
	if err != nil {
		return nil, err
	}
	rec := item.toAuthRequestRecord()
	applyExpiryInPlace(rec, now)
	return rec, nil
}

func (s *DynamoDBStore) ListActiveRequests(ctx context.Context, userID string, now time.Time) ([]*pb.AuthRequestRecord, error) {
	items, err := s.queryAll(ctx, &dynamodb.QueryInput{
		TableName:              &s.tableName,
		IndexName:              aws.String(ddbGSI2Name),
		KeyConditionExpression: aws.String("gsi2_pk = :gpk"),
		ExpressionAttributeValues: map[string]types.AttributeValue{
			":gpk": &types.AttributeValueMemberS{Value: userActiveReqsPK(userID)},
		},
	})
	if err != nil {
		return nil, err
	}
	var out []*pb.AuthRequestRecord
	for _, raw := range items {
		var item ddbRequestItem
		if err := attributevalue.UnmarshalMap(raw, &item); err != nil {
			return nil, err
		}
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

func (s *DynamoDBStore) ListAllNonTerminalRequests(ctx context.Context, _ time.Time) ([]*pb.AuthRequestRecord, error) {
	items, err := s.queryAll(ctx, &dynamodb.QueryInput{
		TableName:              &s.tableName,
		IndexName:              aws.String(ddbGSI1Name),
		KeyConditionExpression: aws.String("gsi1_pk = :gpk"),
		ExpressionAttributeValues: map[string]types.AttributeValue{
			":gpk": &types.AttributeValueMemberS{Value: ddbNonTerminalRequestsPK},
		},
	})
	if err != nil {
		return nil, err
	}
	var out []*pb.AuthRequestRecord
	for _, raw := range items {
		var item ddbRequestItem
		if err := attributevalue.UnmarshalMap(raw, &item); err != nil {
			return nil, err
		}
		rec := item.toAuthRequestRecord()
		if !protocol.IsTerminalState(rec.State) {
			out = append(out, rec)
		}
	}
	return out, nil
}

func (s *DynamoDBStore) TryAcquireReadyLock(ctx context.Context, userID, requestID, deviceID string, now time.Time) (*pb.AuthRequestRecord, error) {
	nowSec, nowNS := timeToSecNS(now)
	out, err := s.client.UpdateItem(ctx, &dynamodb.UpdateItemInput{
		TableName:        &s.tableName,
		Key:              ddbKey(requestPK(requestID), metaSK()),
		UpdateExpression: aws.String("SET #state = :inProgress, active_device_id = :devID, attempt = attempt + :one, ready_at_ns = :readyAtNS REMOVE snooze_until"),
		ConditionExpression: aws.String(
			"attribute_exists(pk) AND user_id = :uid AND (#state = :pending OR #state = :snoozed) AND expires_at > :nowSec",
		),
		ExpressionAttributeNames: map[string]string{
			"#state": "state",
		},
		ExpressionAttributeValues: map[string]types.AttributeValue{
			":inProgress": &types.AttributeValueMemberN{Value: strconv.Itoa(int(pb.RequestState_REQUEST_STATE_IN_PROGRESS))},
			":pending":    &types.AttributeValueMemberN{Value: strconv.Itoa(int(pb.RequestState_REQUEST_STATE_PENDING))},
			":snoozed":    &types.AttributeValueMemberN{Value: strconv.Itoa(int(pb.RequestState_REQUEST_STATE_SNOOZED))},
			":devID":      &types.AttributeValueMemberS{Value: deviceID},
			":one":        &types.AttributeValueMemberN{Value: "1"},
			":readyAtNS":  &types.AttributeValueMemberN{Value: strconv.FormatInt(nowNS, 10)},
			":uid":        &types.AttributeValueMemberS{Value: userID},
			":nowSec":     &types.AttributeValueMemberN{Value: strconv.FormatInt(nowSec, 10)},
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

func (s *DynamoDBStore) ReleaseReadyLock(ctx context.Context, requestID string, attempt uint32, now time.Time) (*pb.AuthRequestRecord, error) {
	nowSec := now.Unix()
	out, err := s.client.UpdateItem(ctx, &dynamodb.UpdateItemInput{
		TableName:        &s.tableName,
		Key:              ddbKey(requestPK(requestID), metaSK()),
		UpdateExpression: aws.String("SET #state = :pending REMOVE active_device_id, ready_at_ns"),
		ConditionExpression: aws.String(
			"attribute_exists(pk) AND #state = :inProgress AND attempt = :attempt AND expires_at > :nowSec",
		),
		ExpressionAttributeNames: map[string]string{
			"#state": "state",
		},
		ExpressionAttributeValues: map[string]types.AttributeValue{
			":pending":    &types.AttributeValueMemberN{Value: strconv.Itoa(int(pb.RequestState_REQUEST_STATE_PENDING))},
			":inProgress": &types.AttributeValueMemberN{Value: strconv.Itoa(int(pb.RequestState_REQUEST_STATE_IN_PROGRESS))},
			":attempt":    &types.AttributeValueMemberN{Value: strconv.FormatUint(uint64(attempt), 10)},
			":nowSec":     &types.AttributeValueMemberN{Value: strconv.FormatInt(nowSec, 10)},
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
	return rec, nil
}

func (s *DynamoDBStore) ReadyAt(ctx context.Context, requestID string) (time.Time, bool, error) {
	item, err := s.getRequestItem(ctx, requestID)
	if errors.Is(err, ErrNotFound) {
		return time.Time{}, false, nil
	}
	if err != nil {
		return time.Time{}, false, err
	}
	if pb.RequestState(item.State) != pb.RequestState_REQUEST_STATE_IN_PROGRESS || item.ReadyAtNS <= 0 {
		return time.Time{}, false, nil
	}
	return time.Unix(0, item.ReadyAtNS).UTC(), true, nil
}

func (s *DynamoDBStore) CompleteRequest(ctx context.Context, requestID string, attempt uint32, now time.Time) (*pb.AuthRequestRecord, error) {
	nowSec := now.Unix()
	out, err := s.client.UpdateItem(ctx, &dynamodb.UpdateItemInput{
		TableName:        &s.tableName,
		Key:              ddbKey(requestPK(requestID), metaSK()),
		UpdateExpression: aws.String("SET #state = :completed REMOVE active_device_id, snooze_until, ready_at_ns, gsi1_pk, gsi1_sk, gsi2_pk, gsi2_sk"),
		ConditionExpression: aws.String(
			"attribute_exists(pk) AND #state = :inProgress AND attempt = :attempt AND expires_at > :nowSec",
		),
		ExpressionAttributeNames: map[string]string{
			"#state": "state",
		},
		ExpressionAttributeValues: map[string]types.AttributeValue{
			":completed":  &types.AttributeValueMemberN{Value: strconv.Itoa(int(pb.RequestState_REQUEST_STATE_COMPLETED))},
			":inProgress": &types.AttributeValueMemberN{Value: strconv.Itoa(int(pb.RequestState_REQUEST_STATE_IN_PROGRESS))},
			":attempt":    &types.AttributeValueMemberN{Value: strconv.FormatUint(uint64(attempt), 10)},
			":nowSec":     &types.AttributeValueMemberN{Value: strconv.FormatInt(nowSec, 10)},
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
		_, _ = s.ExpireRequest(ctx, requestID, now)
		return nil, ErrExpired
	}
	return nil, ErrInvalidState
}

func (s *DynamoDBStore) SnoozeRequest(ctx context.Context, userID, requestID string, triggerAt, escalateAt, now time.Time) (*pb.AuthRequestRecord, error) {
	nowSec := now.Unix()
	item, err := s.getRequestItem(ctx, requestID)
	if err != nil {
		return nil, err
	}
	rec := item.toAuthRequestRecord()
	if rec.UserId != userID {
		return nil, ErrNotFound
	}
	if !protocol.IsTerminalState(rec.State) && nowSec >= rec.ExpiresAt {
		_, _ = s.ExpireRequest(ctx, requestID, now)
		return nil, ErrExpired
	}
	if rec.State != pb.RequestState_REQUEST_STATE_PENDING && rec.State != pb.RequestState_REQUEST_STATE_SNOOZED {
		return nil, ErrInvalidState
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
		TableName:        &s.tableName,
		Key:              ddbKey(requestPK(requestID), metaSK()),
		UpdateExpression: aws.String("SET #state = :snoozed, trigger_at = :trig, escalate_at = :esc, snooze_until = :trig REMOVE active_device_id, ready_at_ns"),
		ConditionExpression: aws.String(
			"attribute_exists(pk) AND user_id = :uid AND (#state = :pending OR #state = :snoozed) AND expires_at > :nowSec",
		),
		ExpressionAttributeNames: map[string]string{
			"#state": "state",
		},
		ExpressionAttributeValues: map[string]types.AttributeValue{
			":snoozed": &types.AttributeValueMemberN{Value: strconv.Itoa(int(pb.RequestState_REQUEST_STATE_SNOOZED))},
			":pending": &types.AttributeValueMemberN{Value: strconv.Itoa(int(pb.RequestState_REQUEST_STATE_PENDING))},
			":trig":    &types.AttributeValueMemberN{Value: strconv.FormatInt(trigUnix, 10)},
			":esc":     &types.AttributeValueMemberN{Value: strconv.FormatInt(escUnix, 10)},
			":uid":     &types.AttributeValueMemberS{Value: userID},
			":nowSec":  &types.AttributeValueMemberN{Value: strconv.FormatInt(nowSec, 10)},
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
	rec = item.toAuthRequestRecord()
	if rec.UserId != userID {
		return nil, ErrNotFound
	}
	if !protocol.IsTerminalState(rec.State) && nowSec >= rec.ExpiresAt {
		_, _ = s.ExpireRequest(ctx, requestID, now)
		return nil, ErrExpired
	}
	return nil, ErrInvalidState
}

func (s *DynamoDBStore) ResumeSnoozedRequest(ctx context.Context, requestID string, now time.Time) (*pb.AuthRequestRecord, error) {
	nowSec := now.Unix()
	out, err := s.client.UpdateItem(ctx, &dynamodb.UpdateItemInput{
		TableName:        &s.tableName,
		Key:              ddbKey(requestPK(requestID), metaSK()),
		UpdateExpression: aws.String("SET #state = :pending REMOVE snooze_until"),
		ConditionExpression: aws.String(
			"attribute_exists(pk) AND #state = :snoozed AND trigger_at <= :nowSec AND expires_at > :nowSec",
		),
		ExpressionAttributeNames: map[string]string{
			"#state": "state",
		},
		ExpressionAttributeValues: map[string]types.AttributeValue{
			":pending": &types.AttributeValueMemberN{Value: strconv.Itoa(int(pb.RequestState_REQUEST_STATE_PENDING))},
			":snoozed": &types.AttributeValueMemberN{Value: strconv.Itoa(int(pb.RequestState_REQUEST_STATE_SNOOZED))},
			":nowSec":  &types.AttributeValueMemberN{Value: strconv.FormatInt(nowSec, 10)},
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

func (s *DynamoDBStore) DenyRequest(ctx context.Context, userID, requestID string, now time.Time) (*pb.AuthRequestRecord, error) {
	nowSec := now.Unix()
	out, err := s.client.UpdateItem(ctx, &dynamodb.UpdateItemInput{
		TableName:        &s.tableName,
		Key:              ddbKey(requestPK(requestID), metaSK()),
		UpdateExpression: aws.String("SET #state = :denied REMOVE active_device_id, snooze_until, ready_at_ns, gsi1_pk, gsi1_sk, gsi2_pk, gsi2_sk"),
		ConditionExpression: aws.String(
			"attribute_exists(pk) AND user_id = :uid AND (#state = :pending OR #state = :snoozed OR #state = :inProgress) AND expires_at > :nowSec",
		),
		ExpressionAttributeNames: map[string]string{
			"#state": "state",
		},
		ExpressionAttributeValues: map[string]types.AttributeValue{
			":denied":     &types.AttributeValueMemberN{Value: strconv.Itoa(int(pb.RequestState_REQUEST_STATE_DENIED))},
			":pending":    &types.AttributeValueMemberN{Value: strconv.Itoa(int(pb.RequestState_REQUEST_STATE_PENDING))},
			":snoozed":    &types.AttributeValueMemberN{Value: strconv.Itoa(int(pb.RequestState_REQUEST_STATE_SNOOZED))},
			":inProgress": &types.AttributeValueMemberN{Value: strconv.Itoa(int(pb.RequestState_REQUEST_STATE_IN_PROGRESS))},
			":uid":        &types.AttributeValueMemberS{Value: userID},
			":nowSec":     &types.AttributeValueMemberN{Value: strconv.FormatInt(nowSec, 10)},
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
	return nil, ErrInvalidState
}

func (s *DynamoDBStore) CancelRequest(ctx context.Context, userID, hostID, requestID string, now time.Time) (*pb.AuthRequestRecord, error) {
	nowSec := now.Unix()
	out, err := s.client.UpdateItem(ctx, &dynamodb.UpdateItemInput{
		TableName:        &s.tableName,
		Key:              ddbKey(requestPK(requestID), metaSK()),
		UpdateExpression: aws.String("SET #state = :cancelled REMOVE active_device_id, snooze_until, ready_at_ns, gsi1_pk, gsi1_sk, gsi2_pk, gsi2_sk"),
		ConditionExpression: aws.String(
			"attribute_exists(pk) AND user_id = :uid AND host_id = :hid AND (#state = :pending OR #state = :snoozed OR #state = :inProgress) AND expires_at > :nowSec",
		),
		ExpressionAttributeNames: map[string]string{
			"#state": "state",
		},
		ExpressionAttributeValues: map[string]types.AttributeValue{
			":cancelled":  &types.AttributeValueMemberN{Value: strconv.Itoa(int(pb.RequestState_REQUEST_STATE_CANCELLED))},
			":pending":    &types.AttributeValueMemberN{Value: strconv.Itoa(int(pb.RequestState_REQUEST_STATE_PENDING))},
			":snoozed":    &types.AttributeValueMemberN{Value: strconv.Itoa(int(pb.RequestState_REQUEST_STATE_SNOOZED))},
			":inProgress": &types.AttributeValueMemberN{Value: strconv.Itoa(int(pb.RequestState_REQUEST_STATE_IN_PROGRESS))},
			":uid":        &types.AttributeValueMemberS{Value: userID},
			":hid":        &types.AttributeValueMemberS{Value: hostID},
			":nowSec":     &types.AttributeValueMemberN{Value: strconv.FormatInt(nowSec, 10)},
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
	out, err := s.client.UpdateItem(ctx, &dynamodb.UpdateItemInput{
		TableName:        &s.tableName,
		Key:              ddbKey(requestPK(requestID), metaSK()),
		UpdateExpression: aws.String("SET #state = :expired REMOVE active_device_id, snooze_until, ready_at_ns, gsi1_pk, gsi1_sk, gsi2_pk, gsi2_sk"),
		ConditionExpression: aws.String(
			"attribute_exists(pk) AND (#state = :pending OR #state = :snoozed OR #state = :inProgress) AND expires_at <= :nowSec",
		),
		ExpressionAttributeNames: map[string]string{
			"#state": "state",
		},
		ExpressionAttributeValues: map[string]types.AttributeValue{
			":expired":    &types.AttributeValueMemberN{Value: strconv.Itoa(int(pb.RequestState_REQUEST_STATE_EXPIRED))},
			":pending":    &types.AttributeValueMemberN{Value: strconv.Itoa(int(pb.RequestState_REQUEST_STATE_PENDING))},
			":snoozed":    &types.AttributeValueMemberN{Value: strconv.Itoa(int(pb.RequestState_REQUEST_STATE_SNOOZED))},
			":inProgress": &types.AttributeValueMemberN{Value: strconv.Itoa(int(pb.RequestState_REQUEST_STATE_IN_PROGRESS))},
			":nowSec":     &types.AttributeValueMemberN{Value: strconv.FormatInt(nowSec, 10)},
		},
		ReturnValues: types.ReturnValueAllNew,
	})
	if err == nil {
		return unmarshalRequestOutput(out.Attributes)
	}
	if !isConditionFailed(err) {
		return nil, err
	}
	if _, getErr := s.getRequestItem(ctx, requestID); getErr != nil {
		return nil, getErr
	}
	return nil, ErrInvalidState
}

func unmarshalRequestOutput(attrs map[string]types.AttributeValue) (*pb.AuthRequestRecord, error) {
	var item ddbRequestItem
	if err := attributevalue.UnmarshalMap(attrs, &item); err != nil {
		return nil, err
	}
	return item.toAuthRequestRecord(), nil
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
		for len(pending[s.tableName]) > 0 {
			out, err := s.client.BatchWriteItem(ctx, &dynamodb.BatchWriteItemInput{
				RequestItems: pending,
			})
			if err != nil {
				return err
			}
			pending = out.UnprocessedItems
		}
	}
	return nil
}

func attrString(av types.AttributeValue) string {
	s, ok := av.(*types.AttributeValueMemberS)
	if !ok {
		return ""
	}
	return s.Value
}
