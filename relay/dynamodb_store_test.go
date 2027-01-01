package relay

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"github.com/aws/aws-sdk-go-v2/feature/dynamodb/attributevalue"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb/types"
	"github.com/conn-castle/agent-access/internal/e2ee"
	"github.com/conn-castle/agent-access/protocol"
	pb "github.com/conn-castle/agent-access/protocol/gen/go/agentaccessv1"
	"google.golang.org/protobuf/proto"
)

// memDynamoDB is an in-memory DynamoDB single-table emulator enforcing
// primary keys, sparse GSIs (GSI1, GSI2, GSI3), ConditionExpression,
// UpdateExpression, ReturnValues, Query pagination, Batch operations, and
// atomic TransactWriteItems with CancellationReasons.
type memDynamoDB struct {
	mu               sync.Mutex
	tableName        string
	items            map[string]map[string]types.AttributeValue // pk + "\x00" + sk -> item
	queryPage        int                                        // optional page cap for testing pagination
	lagGSIs          bool
	gsiSnapshot      map[string]map[string]types.AttributeValue
	beforeUpdate     func()
	failNextTransact error
	failNextGetKey   string
	failNextGetErr   error
}

func newMemDynamoDB(tableName string) *memDynamoDB {
	return &memDynamoDB{
		tableName: tableName,
		items:     make(map[string]map[string]types.AttributeValue),
	}
}

func (m *memDynamoDB) setGSILag(enabled bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.lagGSIs = enabled
	if enabled {
		m.gsiSnapshot = make(map[string]map[string]types.AttributeValue, len(m.items))
		for k, v := range m.items {
			m.gsiSnapshot[k] = cloneItem(v)
		}
	} else {
		m.gsiSnapshot = nil
	}
}

func memCompositeKey(pk, sk string) string {
	return pk + "\x00" + sk
}

func cloneAV(av types.AttributeValue) types.AttributeValue {
	switch v := av.(type) {
	case *types.AttributeValueMemberS:
		return &types.AttributeValueMemberS{Value: v.Value}
	case *types.AttributeValueMemberN:
		return &types.AttributeValueMemberN{Value: v.Value}
	case *types.AttributeValueMemberB:
		return &types.AttributeValueMemberB{Value: bytes.Clone(v.Value)}
	case *types.AttributeValueMemberBOOL:
		return &types.AttributeValueMemberBOOL{Value: v.Value}
	case *types.AttributeValueMemberNULL:
		return &types.AttributeValueMemberNULL{Value: v.Value}
	default:
		return av
	}
}

func cloneItem(item map[string]types.AttributeValue) map[string]types.AttributeValue {
	if item == nil {
		return nil
	}
	cp := make(map[string]types.AttributeValue, len(item))
	for k, v := range item {
		cp[k] = cloneAV(v)
	}
	return cp
}

func keyStrings(key map[string]types.AttributeValue) (string, string, error) {
	pkAV, ok1 := key["pk"].(*types.AttributeValueMemberS)
	skAV, ok2 := key["sk"].(*types.AttributeValueMemberS)
	if !ok1 || !ok2 {
		return "", "", errors.New("missing string pk or sk")
	}
	return pkAV.Value, skAV.Value, nil
}

func (m *memDynamoDB) GetItem(_ context.Context, params *dynamodb.GetItemInput, _ ...func(*dynamodb.Options)) (*dynamodb.GetItemOutput, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if aws.ToString(params.TableName) != m.tableName {
		return nil, fmt.Errorf("unknown table %q", aws.ToString(params.TableName))
	}
	pk, sk, err := keyStrings(params.Key)
	if err != nil {
		return nil, err
	}
	if m.failNextGetErr != nil && (m.failNextGetKey == "" || m.failNextGetKey == memCompositeKey(pk, sk)) {
		err := m.failNextGetErr
		m.failNextGetErr = nil
		m.failNextGetKey = ""
		return nil, err
	}
	item := m.items[memCompositeKey(pk, sk)]
	if item == nil {
		return &dynamodb.GetItemOutput{}, nil
	}
	return &dynamodb.GetItemOutput{Item: cloneItem(item)}, nil
}

func (m *memDynamoDB) PutItem(_ context.Context, params *dynamodb.PutItemInput, _ ...func(*dynamodb.Options)) (*dynamodb.PutItemOutput, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if aws.ToString(params.TableName) != m.tableName {
		return nil, fmt.Errorf("unknown table %q", aws.ToString(params.TableName))
	}
	pk, sk, err := keyStrings(params.Item)
	if err != nil {
		return nil, err
	}
	ck := memCompositeKey(pk, sk)
	existing := m.items[ck]
	if expr := aws.ToString(params.ConditionExpression); expr != "" {
		ok, evalErr := evalCondition(expr, existing, params.ExpressionAttributeNames, params.ExpressionAttributeValues)
		if evalErr != nil {
			return nil, evalErr
		}
		if !ok {
			return nil, &types.ConditionalCheckFailedException{Message: aws.String("condition failed")}
		}
	}
	m.items[ck] = cloneItem(params.Item)
	return &dynamodb.PutItemOutput{}, nil
}

func (m *memDynamoDB) UpdateItem(_ context.Context, params *dynamodb.UpdateItemInput, _ ...func(*dynamodb.Options)) (*dynamodb.UpdateItemOutput, error) {
	// One-shot hook for interleaving another write before the conditional update.
	if fn := m.beforeUpdate; fn != nil {
		m.beforeUpdate = nil
		fn()
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if aws.ToString(params.TableName) != m.tableName {
		return nil, fmt.Errorf("unknown table %q", aws.ToString(params.TableName))
	}
	pk, sk, err := keyStrings(params.Key)
	if err != nil {
		return nil, err
	}
	ck := memCompositeKey(pk, sk)
	existing := m.items[ck]
	if expr := aws.ToString(params.ConditionExpression); expr != "" {
		ok, evalErr := evalCondition(expr, existing, params.ExpressionAttributeNames, params.ExpressionAttributeValues)
		if evalErr != nil {
			return nil, evalErr
		}
		if !ok {
			return nil, &types.ConditionalCheckFailedException{Message: aws.String("condition failed")}
		}
	}
	oldCopy := cloneItem(existing)
	updated, err := applyUpdate(existing, params.Key, aws.ToString(params.UpdateExpression), params.ExpressionAttributeNames, params.ExpressionAttributeValues)
	if err != nil {
		return nil, err
	}
	m.items[ck] = updated
	out := &dynamodb.UpdateItemOutput{}
	switch params.ReturnValues {
	case types.ReturnValueAllOld:
		out.Attributes = oldCopy
	case types.ReturnValueAllNew:
		out.Attributes = cloneItem(updated)
	}
	return out, nil
}

func (m *memDynamoDB) DeleteItem(_ context.Context, params *dynamodb.DeleteItemInput, _ ...func(*dynamodb.Options)) (*dynamodb.DeleteItemOutput, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if aws.ToString(params.TableName) != m.tableName {
		return nil, fmt.Errorf("unknown table %q", aws.ToString(params.TableName))
	}
	pk, sk, err := keyStrings(params.Key)
	if err != nil {
		return nil, err
	}
	ck := memCompositeKey(pk, sk)
	existing := m.items[ck]
	if expr := aws.ToString(params.ConditionExpression); expr != "" {
		ok, evalErr := evalCondition(expr, existing, params.ExpressionAttributeNames, params.ExpressionAttributeValues)
		if evalErr != nil {
			return nil, evalErr
		}
		if !ok {
			return nil, &types.ConditionalCheckFailedException{Message: aws.String("condition failed")}
		}
	}
	delete(m.items, ck)
	return &dynamodb.DeleteItemOutput{}, nil
}

func (m *memDynamoDB) Query(_ context.Context, params *dynamodb.QueryInput, _ ...func(*dynamodb.Options)) (*dynamodb.QueryOutput, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if aws.ToString(params.TableName) != m.tableName {
		return nil, fmt.Errorf("unknown table %q", aws.ToString(params.TableName))
	}
	indexName := aws.ToString(params.IndexName)
	if indexName != "" && aws.ToBool(params.ConsistentRead) {
		return nil, errors.New("ValidationException: Consistent reads are not supported on global secondary indexes")
	}

	pkAttr, skAttr := "pk", "sk"
	switch indexName {
	case "":
	case "GSI1":
		pkAttr, skAttr = "gsi1_pk", "gsi1_sk"
	case "GSI2":
		pkAttr, skAttr = "gsi2_pk", "gsi2_sk"
	case "GSI3":
		pkAttr, skAttr = "gsi3_pk", "gsi3_sk"
	default:
		return nil, fmt.Errorf("unknown index %q", indexName)
	}

	pkVal, skPrefix, hasPrefix, err := parseKeyCondition(aws.ToString(params.KeyConditionExpression), pkAttr, skAttr, params.ExpressionAttributeNames, params.ExpressionAttributeValues)
	if err != nil {
		return nil, err
	}

	source := m.items
	if indexName != "" && m.lagGSIs {
		source = m.gsiSnapshot
	}

	var matched []map[string]types.AttributeValue
	for _, item := range source {
		p := attrString(item[pkAttr])
		if p == "" || p != pkVal {
			continue
		}
		if hasPrefix {
			s := attrString(item[skAttr])
			if !strings.HasPrefix(s, skPrefix) {
				continue
			}
		}
		matched = append(matched, cloneItem(item))
	}
	sort.Slice(matched, func(i, j int) bool {
		si, sj := attrString(matched[i][skAttr]), attrString(matched[j][skAttr])
		if si != sj {
			return si < sj
		}
		return attrString(matched[i]["pk"])+attrString(matched[i]["sk"]) < attrString(matched[j]["pk"])+attrString(matched[j]["sk"])
	})

	start := 0
	if len(params.ExclusiveStartKey) > 0 {
		marker := attrString(params.ExclusiveStartKey["cursor"])
		for idx, it := range matched {
			k := memCompositeKey(attrString(it["pk"]), attrString(it["sk"]))
			if k == marker {
				start = idx + 1
				break
			}
		}
	}

	pageSize := len(matched)
	if m.queryPage > 0 && pageSize > m.queryPage {
		pageSize = m.queryPage
	}
	if params.Limit != nil && int(*params.Limit) > 0 && int(*params.Limit) < pageSize {
		pageSize = int(*params.Limit)
	}
	end := start + pageSize
	if end > len(matched) {
		end = len(matched)
	}
	out := &dynamodb.QueryOutput{
		Items: matched[start:end],
	}
	if end < len(matched) && end > start {
		last := matched[end-1]
		out.LastEvaluatedKey = map[string]types.AttributeValue{
			"cursor": &types.AttributeValueMemberS{Value: memCompositeKey(attrString(last["pk"]), attrString(last["sk"]))},
		}
	}
	if filter := aws.ToString(params.FilterExpression); filter != "" {
		out.Items = nil
		for _, item := range matched[start:end] {
			keep, err := evalCondition(filter, item, params.ExpressionAttributeNames, params.ExpressionAttributeValues)
			if err != nil {
				return nil, err
			}
			if keep {
				out.Items = append(out.Items, item)
			}
		}
	}
	return out, nil
}

func (m *memDynamoDB) BatchGetItem(_ context.Context, params *dynamodb.BatchGetItemInput, _ ...func(*dynamodb.Options)) (*dynamodb.BatchGetItemOutput, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	ka, ok := params.RequestItems[m.tableName]
	if !ok {
		return nil, errors.New("missing table in BatchGetItem")
	}
	var resp []map[string]types.AttributeValue
	for _, k := range ka.Keys {
		pk, sk, err := keyStrings(k)
		if err != nil {
			return nil, err
		}
		if item := m.items[memCompositeKey(pk, sk)]; item != nil {
			resp = append(resp, cloneItem(item))
		}
	}
	return &dynamodb.BatchGetItemOutput{
		Responses: map[string][]map[string]types.AttributeValue{
			m.tableName: resp,
		},
	}, nil
}

func (m *memDynamoDB) BatchWriteItem(_ context.Context, params *dynamodb.BatchWriteItemInput, _ ...func(*dynamodb.Options)) (*dynamodb.BatchWriteItemOutput, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	reqs, ok := params.RequestItems[m.tableName]
	if !ok {
		return nil, errors.New("missing table in BatchWriteItem")
	}
	for _, r := range reqs {
		if r.DeleteRequest != nil {
			pk, sk, err := keyStrings(r.DeleteRequest.Key)
			if err != nil {
				return nil, err
			}
			delete(m.items, memCompositeKey(pk, sk))
		} else if r.PutRequest != nil {
			pk, sk, err := keyStrings(r.PutRequest.Item)
			if err != nil {
				return nil, err
			}
			m.items[memCompositeKey(pk, sk)] = cloneItem(r.PutRequest.Item)
		}
	}
	return &dynamodb.BatchWriteItemOutput{}, nil
}

func (m *memDynamoDB) TransactWriteItems(_ context.Context, params *dynamodb.TransactWriteItemsInput, _ ...func(*dynamodb.Options)) (*dynamodb.TransactWriteItemsOutput, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.failNextTransact != nil {
		err := m.failNextTransact
		m.failNextTransact = nil
		return nil, err
	}

	staged := make(map[string]map[string]types.AttributeValue, len(m.items))
	for k, v := range m.items {
		staged[k] = cloneItem(v)
	}

	reasons := make([]types.CancellationReason, len(params.TransactItems))
	anyFailed := false
	seenKeys := make(map[string]bool)

	for i, ti := range params.TransactItems {
		reasons[i] = types.CancellationReason{Code: aws.String("None")}
		switch {
		case ti.ConditionCheck != nil:
			pk, sk, err := keyStrings(ti.ConditionCheck.Key)
			if err != nil {
				return nil, err
			}
			ck := memCompositeKey(pk, sk)
			if seenKeys[ck] {
				return nil, errors.New("TransactionConflict: duplicate item in transaction")
			}
			seenKeys[ck] = true
			ok, err := evalCondition(aws.ToString(ti.ConditionCheck.ConditionExpression), staged[ck], ti.ConditionCheck.ExpressionAttributeNames, ti.ConditionCheck.ExpressionAttributeValues)
			if err != nil {
				return nil, err
			}
			if !ok {
				reasons[i] = types.CancellationReason{Code: aws.String("ConditionalCheckFailed")}
				anyFailed = true
			}
		case ti.Put != nil:
			pk, sk, err := keyStrings(ti.Put.Item)
			if err != nil {
				return nil, err
			}
			ck := memCompositeKey(pk, sk)
			if seenKeys[ck] {
				return nil, errors.New("TransactionConflict: duplicate item in transaction")
			}
			seenKeys[ck] = true
			if expr := aws.ToString(ti.Put.ConditionExpression); expr != "" {
				ok, err := evalCondition(expr, staged[ck], ti.Put.ExpressionAttributeNames, ti.Put.ExpressionAttributeValues)
				if err != nil {
					return nil, err
				}
				if !ok {
					reasons[i] = types.CancellationReason{Code: aws.String("ConditionalCheckFailed")}
					anyFailed = true
					continue
				}
			}
			staged[ck] = cloneItem(ti.Put.Item)
		case ti.Update != nil:
			pk, sk, err := keyStrings(ti.Update.Key)
			if err != nil {
				return nil, err
			}
			ck := memCompositeKey(pk, sk)
			if seenKeys[ck] {
				return nil, errors.New("TransactionConflict: duplicate item in transaction")
			}
			seenKeys[ck] = true
			if expr := aws.ToString(ti.Update.ConditionExpression); expr != "" {
				ok, err := evalCondition(expr, staged[ck], ti.Update.ExpressionAttributeNames, ti.Update.ExpressionAttributeValues)
				if err != nil {
					return nil, err
				}
				if !ok {
					reasons[i] = types.CancellationReason{Code: aws.String("ConditionalCheckFailed")}
					anyFailed = true
					continue
				}
			}
			updated, err := applyUpdate(staged[ck], ti.Update.Key, aws.ToString(ti.Update.UpdateExpression), ti.Update.ExpressionAttributeNames, ti.Update.ExpressionAttributeValues)
			if err != nil {
				return nil, err
			}
			staged[ck] = updated
		case ti.Delete != nil:
			pk, sk, err := keyStrings(ti.Delete.Key)
			if err != nil {
				return nil, err
			}
			ck := memCompositeKey(pk, sk)
			if seenKeys[ck] {
				return nil, errors.New("TransactionConflict: duplicate item in transaction")
			}
			seenKeys[ck] = true
			if expr := aws.ToString(ti.Delete.ConditionExpression); expr != "" {
				ok, err := evalCondition(expr, staged[ck], ti.Delete.ExpressionAttributeNames, ti.Delete.ExpressionAttributeValues)
				if err != nil {
					return nil, err
				}
				if !ok {
					reasons[i] = types.CancellationReason{Code: aws.String("ConditionalCheckFailed")}
					anyFailed = true
					continue
				}
			}
			delete(staged, ck)
		}
	}

	if anyFailed {
		return nil, &types.TransactionCanceledException{
			Message:             aws.String("Transaction cancelled"),
			CancellationReasons: reasons,
		}
	}
	m.items = staged
	return &dynamodb.TransactWriteItemsOutput{}, nil
}

func (m *memDynamoDB) getRawItem(pk, sk string) map[string]types.AttributeValue {
	m.mu.Lock()
	defer m.mu.Unlock()
	return cloneItem(m.items[memCompositeKey(pk, sk)])
}

func (m *memDynamoDB) countItems() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.items)
}

// --- Expression parsing/evaluation helpers for memDynamoDB ---

func parseKeyCondition(expr, pkAttr, skAttr string, names map[string]string, vals map[string]types.AttributeValue) (string, string, bool, error) {
	parts := strings.Split(expr, " AND ")
	if len(parts) == 0 || len(parts) > 2 {
		return "", "", false, fmt.Errorf("unsupported KeyConditionExpression: %q", expr)
	}
	eqParts := strings.SplitN(strings.TrimSpace(parts[0]), "=", 2)
	if len(eqParts) != 2 || resolveAttrName(strings.TrimSpace(eqParts[0]), names) != pkAttr {
		return "", "", false, fmt.Errorf("expected %s = :val in %q", pkAttr, expr)
	}
	pkAV := vals[strings.TrimSpace(eqParts[1])]
	pkStr := attrString(pkAV)
	if len(parts) == 1 {
		return pkStr, "", false, nil
	}
	p2 := strings.TrimSpace(parts[1])
	if !strings.HasPrefix(p2, "begins_with(") || !strings.HasSuffix(p2, ")") {
		return "", "", false, fmt.Errorf("unsupported SK KeyConditionExpression: %q", p2)
	}
	inner := strings.TrimSuffix(strings.TrimPrefix(p2, "begins_with("), ")")
	args := strings.SplitN(inner, ",", 2)
	if len(args) != 2 || resolveAttrName(strings.TrimSpace(args[0]), names) != skAttr {
		return "", "", false, fmt.Errorf("invalid begins_with target in %q", p2)
	}
	prefix := attrString(vals[strings.TrimSpace(args[1])])
	return pkStr, prefix, true, nil
}

func resolveAttrName(tok string, names map[string]string) string {
	if strings.HasPrefix(tok, "#") {
		if n, ok := names[tok]; ok {
			return n
		}
	}
	return tok
}

func applyUpdate(existing, key map[string]types.AttributeValue, expr string, names map[string]string, vals map[string]types.AttributeValue) (map[string]types.AttributeValue, error) {
	item := cloneItem(existing)
	if item == nil {
		item = cloneItem(key)
	}

	// Split into SET and REMOVE clauses.
	var setClause, removeClause string
	rest := strings.TrimSpace(expr)
	if idx := strings.Index(rest, " REMOVE "); idx >= 0 {
		setPart := strings.TrimSpace(rest[:idx])
		removeClause = strings.TrimSpace(rest[idx+len(" REMOVE "):])
		if strings.HasPrefix(setPart, "SET ") {
			setClause = strings.TrimSpace(strings.TrimPrefix(setPart, "SET "))
		}
	} else if strings.HasPrefix(rest, "SET ") {
		setClause = strings.TrimSpace(strings.TrimPrefix(rest, "SET "))
	} else if strings.HasPrefix(rest, "REMOVE ") {
		removeClause = strings.TrimSpace(strings.TrimPrefix(rest, "REMOVE "))
	}

	if setClause != "" {
		for _, assign := range strings.Split(setClause, ",") {
			kv := strings.SplitN(strings.TrimSpace(assign), "=", 2)
			if len(kv) != 2 {
				return nil, fmt.Errorf("invalid SET assignment %q", assign)
			}
			attr := resolveAttrName(strings.TrimSpace(kv[0]), names)
			rhs := strings.TrimSpace(kv[1])
			if addParts := strings.SplitN(rhs, "+", 2); len(addParts) == 2 {
				leftTok := resolveAttrName(strings.TrimSpace(addParts[0]), names)
				rightTok := strings.TrimSpace(addParts[1])
				baseVal := int64(0)
				if existingAV, ok := item[leftTok].(*types.AttributeValueMemberN); ok {
					parsed, err := strconv.ParseInt(existingAV.Value, 10, 64)
					if err != nil {
						return nil, err
					}
					baseVal = parsed
				}
				deltaAV, ok := vals[rightTok].(*types.AttributeValueMemberN)
				if !ok {
					return nil, fmt.Errorf("expected numeric delta %q", rightTok)
				}
				delta, err := strconv.ParseInt(deltaAV.Value, 10, 64)
				if err != nil {
					return nil, err
				}
				item[attr] = &types.AttributeValueMemberN{Value: strconv.FormatInt(baseVal+delta, 10)}
				continue
			}
			v, ok := vals[rhs]
			if !ok {
				return nil, fmt.Errorf("missing ExpressionAttributeValue %q", rhs)
			}
			item[attr] = cloneAV(v)
		}
	}

	if removeClause != "" {
		for _, rawAttr := range strings.Split(removeClause, ",") {
			attr := resolveAttrName(strings.TrimSpace(rawAttr), names)
			delete(item, attr)
		}
	}
	return item, nil
}

type condToken struct {
	kind string // "IDENT", "OP", "LPAREN", "RPAREN", "AND", "OR", "COMMA"
	val  string
}

func tokenizeCond(expr string) []condToken {
	var tokens []condToken
	i := 0
	for i < len(expr) {
		c := expr[i]
		if c == ' ' || c == '\t' || c == '\n' {
			i++
			continue
		}
		if c == '(' {
			tokens = append(tokens, condToken{"LPAREN", "("})
			i++
			continue
		}
		if c == ')' {
			tokens = append(tokens, condToken{"RPAREN", ")"})
			i++
			continue
		}
		if c == ',' {
			tokens = append(tokens, condToken{"COMMA", ","})
			i++
			continue
		}
		if i+1 < len(expr) && (expr[i:i+2] == "<>" || expr[i:i+2] == "<=" || expr[i:i+2] == ">=") {
			tokens = append(tokens, condToken{"OP", expr[i : i+2]})
			i += 2
			continue
		}
		if c == '=' || c == '<' || c == '>' {
			tokens = append(tokens, condToken{"OP", string(c)})
			i++
			continue
		}
		j := i
		for j < len(expr) && expr[j] != ' ' && expr[j] != '\t' && expr[j] != '(' && expr[j] != ')' && expr[j] != ',' && expr[j] != '=' && expr[j] != '<' && expr[j] != '>' {
			j++
		}
		word := expr[i:j]
		switch word {
		case "AND":
			tokens = append(tokens, condToken{"AND", "AND"})
		case "OR":
			tokens = append(tokens, condToken{"OR", "OR"})
		default:
			tokens = append(tokens, condToken{"IDENT", word})
		}
		i = j
	}
	return tokens
}

type condParser struct {
	tokens []condToken
	pos    int
	item   map[string]types.AttributeValue
	names  map[string]string
	vals   map[string]types.AttributeValue
}

func evalCondition(expr string, item map[string]types.AttributeValue, names map[string]string, vals map[string]types.AttributeValue) (bool, error) {
	p := &condParser{
		tokens: tokenizeCond(expr),
		item:   item,
		names:  names,
		vals:   vals,
	}
	res, err := p.parseOr()
	if err != nil {
		return false, err
	}
	if p.pos != len(p.tokens) {
		return false, fmt.Errorf("unexpected trailing token %+v in %q", p.tokens[p.pos], expr)
	}
	return res, nil
}

func (p *condParser) parseOr() (bool, error) {
	left, err := p.parseAnd()
	if err != nil {
		return false, err
	}
	for p.pos < len(p.tokens) && p.tokens[p.pos].kind == "OR" {
		p.pos++
		right, err := p.parseAnd()
		if err != nil {
			return false, err
		}
		left = left || right
	}
	return left, nil
}

func (p *condParser) parseAnd() (bool, error) {
	left, err := p.parsePrimary()
	if err != nil {
		return false, err
	}
	for p.pos < len(p.tokens) && p.tokens[p.pos].kind == "AND" {
		p.pos++
		right, err := p.parsePrimary()
		if err != nil {
			return false, err
		}
		left = left && right
	}
	return left, nil
}

func (p *condParser) parsePrimary() (bool, error) {
	if p.pos >= len(p.tokens) {
		return false, errors.New("unexpected end of condition expression")
	}
	tok := p.tokens[p.pos]
	if tok.kind == "LPAREN" {
		p.pos++
		v, err := p.parseOr()
		if err != nil {
			return false, err
		}
		if p.pos >= len(p.tokens) || p.tokens[p.pos].kind != "RPAREN" {
			return false, errors.New("missing closing paren")
		}
		p.pos++
		return v, nil
	}
	if tok.kind == "IDENT" && (tok.val == "attribute_exists" || tok.val == "attribute_not_exists") {
		p.pos++
		if p.pos+2 >= len(p.tokens) || p.tokens[p.pos].kind != "LPAREN" || p.tokens[p.pos+2].kind != "RPAREN" {
			return false, fmt.Errorf("malformed %s call", tok.val)
		}
		attr := resolveAttrName(p.tokens[p.pos+1].val, p.names)
		p.pos += 3
		_, exists := p.item[attr]
		if tok.val == "attribute_exists" {
			return exists, nil
		}
		return !exists, nil
	}
	if tok.kind == "IDENT" && p.pos+2 < len(p.tokens) && p.tokens[p.pos+1].kind == "OP" {
		lhsTok := p.tokens[p.pos].val
		op := p.tokens[p.pos+1].val
		rhsTok := p.tokens[p.pos+2].val
		p.pos += 3
		lhs := p.resolveOperand(lhsTok)
		rhs := p.resolveOperand(rhsTok)
		return compareAV(lhs, op, rhs)
	}
	return false, fmt.Errorf("unexpected token %+v", tok)
}

func (p *condParser) resolveOperand(tok string) types.AttributeValue {
	if strings.HasPrefix(tok, ":") {
		return p.vals[tok]
	}
	if p.item == nil {
		return nil
	}
	return p.item[resolveAttrName(tok, p.names)]
}

func compareAV(lhs types.AttributeValue, op string, rhs types.AttributeValue) (bool, error) {
	if lhs == nil || rhs == nil {
		if op == "<>" {
			return lhs != rhs, nil
		}
		return false, nil
	}
	switch lv := lhs.(type) {
	case *types.AttributeValueMemberS:
		rv, ok := rhs.(*types.AttributeValueMemberS)
		if !ok {
			return false, nil
		}
		switch op {
		case "=":
			return lv.Value == rv.Value, nil
		case "<>":
			return lv.Value != rv.Value, nil
		case "<":
			return lv.Value < rv.Value, nil
		case "<=":
			return lv.Value <= rv.Value, nil
		case ">":
			return lv.Value > rv.Value, nil
		case ">=":
			return lv.Value >= rv.Value, nil
		}
	case *types.AttributeValueMemberN:
		rv, ok := rhs.(*types.AttributeValueMemberN)
		if !ok {
			return false, nil
		}
		ln, err1 := strconv.ParseInt(lv.Value, 10, 64)
		rn, err2 := strconv.ParseInt(rv.Value, 10, 64)
		if err1 != nil || err2 != nil {
			return false, fmt.Errorf("numeric compare error: %v / %v", err1, err2)
		}
		switch op {
		case "=":
			return ln == rn, nil
		case "<>":
			return ln != rn, nil
		case "<":
			return ln < rn, nil
		case "<=":
			return ln <= rn, nil
		case ">":
			return ln > rn, nil
		case ">=":
			return ln >= rn, nil
		}
	case *types.AttributeValueMemberBOOL:
		rv, ok := rhs.(*types.AttributeValueMemberBOOL)
		if !ok {
			return false, nil
		}
		switch op {
		case "=":
			return lv.Value == rv.Value, nil
		case "<>":
			return lv.Value != rv.Value, nil
		}
	case *types.AttributeValueMemberL:
		if op == "=" {
			return reflect.DeepEqual(lhs, rhs), nil
		}
	}
	return false, fmt.Errorf("unsupported comparison %T %s %T", lhs, op, rhs)
}

// --- Tests ---

func newTestDDBStore(t *testing.T) (*DynamoDBStore, *memDynamoDB) {
	t.Helper()
	ddb := newMemDynamoDB("agent-access-test")
	store, err := NewDynamoDBStore(ddb, "agent-access-test")
	if err != nil {
		t.Fatalf("NewDynamoDBStore: %v", err)
	}
	return store, ddb
}

func TestNewDynamoDBStoreValidation(t *testing.T) {
	if _, err := NewDynamoDBStore(nil, "tbl"); err == nil {
		t.Fatal("expected error for nil client")
	}
	if _, err := NewDynamoDBStore(newMemDynamoDB("tbl"), "   "); err == nil {
		t.Fatal("expected error for empty table name")
	}
}

func TestDynamoDBStoreAccountsKeysAndSignInWithAppleConcurrency(t *testing.T) {
	store, _ := newTestDDBStore(t)
	ctx := context.Background()
	now := time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)

	// RegisterAccountKey on missing account -> ErrNotFound.
	if _, _, err := store.RegisterAccountKey(ctx, "missing", "key-1"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound, got %v", err)
	}

	// EnsureAccount create & update.
	if err := store.EnsureAccount(ctx, "user-1", now.Add(time.Hour), now); err != nil {
		t.Fatalf("EnsureAccount create: %v", err)
	}
	acct, err := store.GetAccount(ctx, "user-1")
	if err != nil || acct.UserID != "user-1" || !acct.EntitledUntil.Equal(now.Add(time.Hour)) {
		t.Fatalf("unexpected GetAccount: acct=%+v err=%v", acct, err)
	}

	// RegisterAccountKey: first succeeds created=true, repeat same key created=false, different key ErrConflict.
	kid, created, err := store.RegisterAccountKey(ctx, "user-1", "key-alpha")
	if err != nil || !created || kid != "key-alpha" {
		t.Fatalf("first RegisterAccountKey: kid=%q created=%v err=%v", kid, created, err)
	}
	kid, created, err = store.RegisterAccountKey(ctx, "user-1", "key-alpha")
	if err != nil || created || kid != "key-alpha" {
		t.Fatalf("idempotent RegisterAccountKey: kid=%q created=%v err=%v", kid, created, err)
	}
	kid, created, err = store.RegisterAccountKey(ctx, "user-1", "key-beta")
	if !errors.Is(err, ErrConflict) || created || kid != "key-alpha" {
		t.Fatalf("conflicting RegisterAccountKey: kid=%q created=%v err=%v", kid, created, err)
	}

	// Concurrent first SignInWithApple for the same Apple subject must map to ONE canonical user_id.
	const workers = 8
	userIDs := make(chan string, workers)
	devIDs := make(chan string, workers)
	errs := make(chan error, workers)
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			tok, hash, err := e2ee.GenerateOpaqueToken()
			if err != nil {
				errs <- err
				return
			}
			uid, dev, _, _, err := store.SignInWithApple(ctx, "apple-sub-concurrent", fmt.Sprintf("Phone-%d", idx), pb.DevicePlatform_DEVICE_PLATFORM_IOS, tok, hash, now)
			if err != nil {
				errs <- err
				return
			}
			userIDs <- uid
			devIDs <- dev.Id
		}(i)
	}
	wg.Wait()
	close(userIDs)
	close(devIDs)
	close(errs)
	for err := range errs {
		t.Fatalf("concurrent SignInWithApple error: %v", err)
	}
	var canonicalUID string
	for uid := range userIDs {
		if canonicalUID == "" {
			canonicalUID = uid
		} else if uid != canonicalUID {
			t.Fatalf("concurrent SignInWithApple minted different user_ids: %q vs %q", canonicalUID, uid)
		}
	}
	seenDevs := make(map[string]bool)
	for did := range devIDs {
		if seenDevs[did] {
			t.Fatalf("duplicate device_id %q", did)
		}
		seenDevs[did] = true
	}
	if len(seenDevs) != workers {
		t.Fatalf("expected %d distinct devices, got %d", workers, len(seenDevs))
	}

	sub, err := store.GetAccountAppleSubject(ctx, canonicalUID)
	if err != nil || sub != "apple-sub-concurrent" {
		t.Fatalf("GetAccountAppleSubject: sub=%q err=%v", sub, err)
	}

	// Token collision rejected with ErrConflict.
	_, dupHash, _ := e2ee.GenerateOpaqueToken()
	if err := store.CreateUserSession(ctx, canonicalUID, dupHash); err != nil {
		t.Fatalf("CreateUserSession: %v", err)
	}
	if err := store.CreateUserSession(ctx, canonicalUID, dupHash); !errors.Is(err, ErrConflict) {
		t.Fatalf("expected ErrConflict on duplicate token hash, got %v", err)
	}
}

func TestDynamoDBStoreEntitlementVerifyRestoreRequeryAndWebhook(t *testing.T) {
	store, _ := newTestDDBStore(t)
	ctx := context.Background()
	now := time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)

	tokA, hashA, _ := e2ee.GenerateOpaqueToken()
	tokB, hashB, _ := e2ee.GenerateOpaqueToken()
	userA, _, _, _, err := store.SignInWithApple(ctx, "sub-a", "iPhone-A", pb.DevicePlatform_DEVICE_PLATFORM_IOS, tokA, hashA, now)
	if err != nil {
		t.Fatalf("SignInWithApple A: %v", err)
	}
	userB, _, _, _, err := store.SignInWithApple(ctx, "sub-b", "iPhone-B", pb.DevicePlatform_DEVICE_PLATFORM_IOS, tokB, hashB, now)
	if err != nil {
		t.Fatalf("SignInWithApple B: %v", err)
	}

	t1 := now.Add(24 * time.Hour)
	entA, err := store.VerifyOrRestoreEntitlement(ctx, userA, "tx-shared-1", userA, t1, false, now, false, now)
	if err != nil || !entA.Active || entA.EntitledUntil != t1.Unix() {
		t.Fatalf("verify A: ent=%+v err=%v", entA, err)
	}

	// Cross-account verify (allowTransfer=false) rejects with ErrConflict and preserves userA.
	if _, err := store.VerifyOrRestoreEntitlement(ctx, userB, "tx-shared-1", userA, t1, false, now, false, now); !errors.Is(err, ErrConflict) {
		t.Fatalf("expected ErrConflict on cross-account verify, got %v", err)
	}
	entCheckA, _ := store.GetEntitlementStatus(ctx, userA, now)
	if !entCheckA.Active {
		t.Fatalf("expected userA to remain active, got %+v", entCheckA)
	}

	// Cross-account restore (allowTransfer=true) atomically transfers tx-shared-1 to userB and zeros userA.
	entB, err := store.VerifyOrRestoreEntitlement(ctx, userB, "tx-shared-1", userA, t1, false, now, true, now)
	if err != nil || !entB.Active || entB.EntitledUntil != t1.Unix() {
		t.Fatalf("restore B: ent=%+v err=%v", entB, err)
	}
	entAfterA, err := store.GetEntitlementStatus(ctx, userA, now)
	if err != nil || entAfterA.Active || entAfterA.EntitledUntil != 0 {
		t.Fatalf("expected userA entitlement zeroed after transfer, got %+v err=%v", entAfterA, err)
	}
	txA, _ := store.GetUserOriginalTransactionID(ctx, userA)
	txB, _ := store.GetUserOriginalTransactionID(ctx, userB)
	if txA != "" || txB != "tx-shared-1" {
		t.Fatalf("unexpected tx bindings after transfer: txA=%q txB=%q", txA, txB)
	}

	// Concurrent TryClaimEntitlementRequery on expiry: exactly 1 claimant wins.
	expiredNow := t1.Add(time.Minute)
	var claims int
	var mu sync.Mutex
	var wg sync.WaitGroup
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, claimed, err := store.TryClaimEntitlementRequery(ctx, userB, "tx-shared-1", t1, expiredNow)
			if err != nil {
				t.Errorf("TryClaimEntitlementRequery error: %v", err)
				return
			}
			if claimed {
				mu.Lock()
				claims++
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if claims != 1 {
		t.Fatalf("expected exactly 1 requery claim, got %d", claims)
	}

	// ApplyEntitlementUpdate via originalTxID extends and then revokes.
	t2 := expiredNow.Add(30 * 24 * time.Hour)
	updated, err := store.ApplyEntitlementUpdate(ctx, "", "tx-shared-1", t2, false, expiredNow, 0, "", expiredNow)
	if err != nil || !updated.Active || updated.EntitledUntil != t2.Unix() {
		t.Fatalf("ApplyEntitlementUpdate renew: %+v err=%v", updated, err)
	}
	revoked, err := store.ApplyEntitlementUpdate(ctx, "", "tx-shared-1", t2, true, expiredNow.Add(time.Second), 0, "", expiredNow)
	if err != nil || revoked.Active || revoked.EntitledUntil != 0 {
		t.Fatalf("ApplyEntitlementUpdate revoke: %+v err=%v", revoked, err)
	}
}

func TestDynamoDBStoreDevicesAPNsPairingAndDeleteAccount(t *testing.T) {
	store, ddb := newTestDDBStore(t)
	ddb.queryPage = 2 // force pagination across GSI/base queries
	ctx := context.Background()
	now := time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)

	if err := store.EnsureAccount(ctx, "user-dev", now.Add(time.Hour), now); err != nil {
		t.Fatalf("EnsureAccount: %v", err)
	}
	_, hash1, _ := e2ee.GenerateOpaqueToken()
	_, hash2, _ := e2ee.GenerateOpaqueToken()
	if err := store.CreateDevice(ctx, &StoredDevice{
		ID:        "dev-1",
		UserID:    "user-dev",
		Name:      "iPhone 1",
		Platform:  pb.DevicePlatform_DEVICE_PLATFORM_IOS,
		APNSToken: "apns-tok-shared",
		CreatedAt: now,
	}, hash1); err != nil {
		t.Fatalf("CreateDevice 1: %v", err)
	}
	if err := store.CreateDevice(ctx, &StoredDevice{
		ID:        "dev-2",
		UserID:    "user-dev",
		Name:      "iPad 2",
		Platform:  pb.DevicePlatform_DEVICE_PLATFORM_IPADOS,
		APNSToken: "apns-tok-shared",
		CreatedAt: now.Add(time.Second),
	}, hash2); err != nil {
		t.Fatalf("CreateDevice 2: %v", err)
	}

	devs, _, err := store.ListDevicesAndHosts(ctx, "user-dev")
	if err != nil || len(devs) != 2 {
		t.Fatalf("ListDevicesAndHosts: devs=%+v err=%v", devs, err)
	}
	if devs[0].APNSToken != "" || devs[1].APNSToken != "apns-tok-shared" {
		t.Fatalf("expected APNs uniqueness on CreateDevice, got %+v, %+v", devs[0], devs[1])
	}

	tUpdate := now.Add(5 * time.Second)
	if err := store.UpdateDeviceAPNsToken(ctx, "user-dev", "dev-1", "apns-tok-shared", tUpdate); err != nil {
		t.Fatalf("UpdateDeviceAPNsToken: %v", err)
	}
	devs, _, _ = store.ListDevicesAndHosts(ctx, "user-dev")
	if devs[0].APNSToken != "apns-tok-shared" || devs[1].APNSToken != "" {
		t.Fatalf("expected APNs uniqueness on UpdateDeviceAPNsToken, got %+v, %+v", devs[0], devs[1])
	}

	// ClearDeviceAPNsToken checks userID, expectedToken, expectedGen, and timestamp.
	if err := store.ClearDeviceAPNsToken(ctx, "user-dev", "dev-1", "different-token", devs[0].APNsGeneration, tUpdate.UnixMilli()); err != nil {
		t.Fatalf("ClearDeviceAPNsToken mismatch: %v", err)
	}
	devs, _, _ = store.ListDevicesAndHosts(ctx, "user-dev")
	if devs[0].APNSToken != "apns-tok-shared" {
		t.Fatalf("expected APNs token preserved on mismatch, got %q", devs[0].APNSToken)
	}
	if err := store.ClearDeviceAPNsToken(ctx, "user-dev", "dev-1", "apns-tok-shared", devs[0].APNsGeneration, tUpdate.UnixMilli()); err != nil {
		t.Fatalf("ClearDeviceAPNsToken: %v", err)
	}
	devs, _, _ = store.ListDevicesAndHosts(ctx, "user-dev")
	if devs[0].APNSToken != "" {
		t.Fatalf("expected cleared APNs token, got %q", devs[0].APNSToken)
	}
	if err := store.ClearDeviceAPNsToken(ctx, "user-dev", "dev-nonexistent", "apns-tok-shared", 1, tUpdate.UnixMilli()); err != nil {
		t.Fatalf("ClearDeviceAPNsToken missing device: %v", err)
	}

	// Pairing session TTL attribute & one-time poll.
	_, pollHash, _ := e2ee.GenerateOpaqueToken()
	_, hostTokHash, _ := e2ee.GenerateOpaqueToken()
	pairExp := now.Add(10 * time.Minute)
	if err := store.CreatePairingSession(ctx, &PairingSession{
		LookupID:         "pair-1",
		HostEphemeralPub: []byte("pub-1234567890123456789012345678"),
		PubMAC:           []byte("mac-1234567890123456789012345678"),
		HostName:         "buildbox",
		PollTokenHash:    pollHash,
		ExpiresAt:        pairExp,
	}); err != nil {
		t.Fatalf("CreatePairingSession: %v", err)
	}
	rawPair := ddb.getRawItem(pairingPK("pair-1"), metaSK())
	if rawPair == nil {
		t.Fatal("missing raw pairing item")
	}
	if ttlAV, ok := rawPair["ttl"].(*types.AttributeValueMemberN); !ok || ttlAV.Value != strconv.FormatInt(pairExp.Unix(), 10) {
		t.Fatalf("expected pairing ttl=%d, got %+v", pairExp.Unix(), rawPair["ttl"])
	}

	if err := store.ApprovePairingSession(ctx, "pair-1", &StoredHost{
		ID:        "host-1",
		UserID:    "user-dev",
		Name:      "buildbox",
		CreatedAt: now,
	}, hostTokHash, []byte("enc"), []byte("ct"), now); err != nil {
		t.Fatalf("ApprovePairingSession: %v", err)
	}
	// Second approve fails with ErrConflict.
	if err := store.ApprovePairingSession(ctx, "pair-1", &StoredHost{
		ID:        "host-2",
		UserID:    "user-dev",
		Name:      "buildbox",
		CreatedAt: now,
	}, hostTokHash, []byte("enc"), []byte("ct"), now); !errors.Is(err, ErrConflict) {
		t.Fatalf("expected ErrConflict on double approve, got %v", err)
	}
	// One-time PollPairingSession returns approved session then deletes it.
	polled, err := store.PollPairingSession(ctx, "pair-1", pollHash, now)
	if err != nil || !polled.Approved || polled.HostID != "host-1" {
		t.Fatalf("PollPairingSession: polled=%+v err=%v", polled, err)
	}
	if _, err := store.PollPairingSession(ctx, "pair-1", pollHash, now); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound after one-time poll, got %v", err)
	}

	// IsHostActive / IsDeviceActive / RevokeDeviceOrHost.
	if active, err := store.IsHostActive(ctx, "user-dev", "host-1"); err != nil || !active {
		t.Fatalf("IsHostActive: active=%v err=%v", active, err)
	}
	if active, err := store.IsDeviceActive(ctx, "user-dev", "dev-1"); err != nil || !active {
		t.Fatalf("IsDeviceActive: active=%v err=%v", active, err)
	}
	kind, err := store.RevokeDeviceOrHost(ctx, "user-dev", "dev-1")
	if err != nil || kind != PrincipalDevice {
		t.Fatalf("RevokeDeviceOrHost: kind=%v err=%v", kind, err)
	}
	if _, err := store.LookupToken(ctx, hash1); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("expected ErrUnauthorized for revoked device token, got %v", err)
	}

	// Create a request and verify DeleteAccount removes all user items including requests and tokens.
	const reqDelID = "req_dddd0000000000000000000000000001"
	if err := store.CreateRequest(ctx, &pb.AuthRequestRecord{
		Id:         reqDelID,
		UserId:     "user-dev",
		HostId:     "host-1",
		State:      pb.RequestState_REQUEST_STATE_PENDING,
		CreatedAt:  now.Unix(),
		TriggerAt:  now.Unix(),
		EscalateAt: now.Add(5 * time.Minute).Unix(),
		ExpiresAt:  now.Add(24 * time.Hour).Unix(),
	}); err != nil {
		t.Fatalf("CreateRequest: %v", err)
	}
	if err := store.DeleteAccount(ctx, "user-dev"); err != nil {
		t.Fatalf("DeleteAccount: %v", err)
	}
	if _, err := store.GetAccount(ctx, "user-dev"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound after DeleteAccount, got %v", err)
	}
	if _, err := store.LookupToken(ctx, hostTokHash); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("expected ErrUnauthorized for deleted account host token, got %v", err)
	}
	if _, err := store.GetRequest(ctx, reqDelID, now); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound for deleted account request, got %v", err)
	}
	if ddb.countItems() != 0 {
		t.Fatalf("expected all user items removed after DeleteAccount, remaining=%d", ddb.countItems())
	}
}

func TestDynamoDBStoreRequestStateMachineExpiryAndConcurrency(t *testing.T) {
	store, ddb := newTestDDBStore(t)
	ctx := context.Background()
	now := time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)

	if err := store.EnsureAccount(ctx, "user-req", now.Add(time.Hour), now); err != nil {
		t.Fatalf("EnsureAccount: %v", err)
	}

	const reqID1 = "req_00000000000000000000000000000101"
	rec := &pb.AuthRequestRecord{
		Id:         reqID1,
		UserId:     "user-req",
		HostId:     "host-req",
		State:      pb.RequestState_REQUEST_STATE_PENDING,
		CreatedAt:  now.Unix(),
		TriggerAt:  now.Unix(),
		EscalateAt: now.Add(5 * time.Minute).Unix(),
		ExpiresAt:  now.Add(24 * time.Hour).Unix(),
		Payload: &pb.SealedEnvelope{
			Version:    1,
			Salt:       bytes.Repeat([]byte{0x42}, protocol.KeySize),
			Ciphertext: []byte("opaque-ciphertext"),
		},
	}
	if err := store.CreateRequest(ctx, rec); err != nil {
		t.Fatalf("CreateRequest: %v", err)
	}
	if err := store.CreateRequest(ctx, rec); !errors.Is(err, ErrConflict) {
		t.Fatalf("expected ErrConflict on duplicate CreateRequest, got %v", err)
	}
	if gotRec, err := store.GetRequest(ctx, reqID1, now); err != nil || !proto.Equal(gotRec.Payload, rec.Payload) {
		t.Fatalf("GetRequest payload mismatch: got=%+v err=%v", gotRec, err)
	}

	// Verify ttl attribute equals expires_at + 7 days grace, SACTREQ# pointer exists, and neither GSI1 nor GSI2 is written.
	rawReq := ddb.getRawItem(requestPK(reqID1), metaSK())
	wantTTL := rec.ExpiresAt + requestTTLGraceSeconds
	if ttlAV, ok := rawReq["ttl"].(*types.AttributeValueMemberN); !ok || ttlAV.Value != strconv.FormatInt(wantTTL, 10) {
		t.Fatalf("expected request ttl=%d, got %+v", wantTTL, rawReq["ttl"])
	}
	if _, hasGSI1 := rawReq["gsi1_pk"]; hasGSI1 {
		t.Fatal("expected gsi1_pk (REQ_STATE#NONTERMINAL) not written on serverless request item")
	}
	if _, hasGSI2 := rawReq["gsi2_pk"]; hasGSI2 {
		t.Fatal("expected gsi2_pk not written on request item")
	}
	if ddb.getRawItem(userPK("user-req"), "SACTREQ#"+reqID1) == nil {
		t.Fatal("expected SACTREQ# active pointer written")
	}

	// Verify legacy ECS ACTREQ# pointers are isolated and never returned by serverless ListActiveRequests!
	const legacyReqID = "req_eeeeeeee000000000000000000000001"
	ddb.mu.Lock()
	ddb.items[memCompositeKey(userPK("user-req"), "ACTREQ#"+legacyReqID)] = map[string]types.AttributeValue{
		"pk":          &types.AttributeValueMemberS{Value: userPK("user-req")},
		"sk":          &types.AttributeValueMemberS{Value: "ACTREQ#" + legacyReqID},
		"entity_type": &types.AttributeValueMemberS{Value: ddbEntityActiveReq},
		"request_id":  &types.AttributeValueMemberS{Value: legacyReqID},
		"user_id":     &types.AttributeValueMemberS{Value: "user-req"},
	}
	ddb.mu.Unlock()
	listed, err := store.ListActiveRequests(ctx, "user-req", now)
	if err != nil || len(listed) != 1 || listed[0].Id != reqID1 {
		t.Fatalf("expected only SACTREQ# request %s, got %+v err=%v", reqID1, listed, err)
	}

	// Concurrent TryAcquireReadyLock: exactly 1 device wins, others get ErrAlreadyInProgress.
	const contenders = 6
	var wins int
	var inProgressErrs int
	var mu sync.Mutex
	var wg sync.WaitGroup
	leaseUntil := now.Add(30 * time.Second)
	for i := 0; i < contenders; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			got, err := store.TryAcquireReadyLock(ctx, "user-req", reqID1, fmt.Sprintf("dev-%d", idx), leaseUntil, now)
			mu.Lock()
			defer mu.Unlock()
			if err == nil {
				wins++
				if got.Attempt != 1 || got.State != pb.RequestState_REQUEST_STATE_IN_PROGRESS {
					t.Errorf("unexpected winner record: %+v", got)
				}
			} else if errors.Is(err, ErrAlreadyInProgress) {
				inProgressErrs++
			} else {
				t.Errorf("unexpected TryAcquireReadyLock error: %v", err)
			}
		}(i)
	}
	wg.Wait()
	if wins != 1 || inProgressErrs != contenders-1 {
		t.Fatalf("expected 1 win and %d ErrAlreadyInProgress, got wins=%d errs=%d", contenders-1, wins, inProgressErrs)
	}

	metaLocked, err := store.GetRequestMeta(ctx, reqID1)
	if err != nil || metaLocked.AttemptLeaseUntil != leaseUntil.Unix() {
		t.Fatalf("expected AttemptLeaseUntil=%d, got %+v err=%v", leaseUntil.Unix(), metaLocked, err)
	}

	// ReleaseReadyLock with stale attempt is a no-op; matching attempt returns to PENDING.
	stale, staleReleased, err := store.ReleaseReadyLock(ctx, reqID1, 99, now)
	if err != nil || staleReleased || stale.State != pb.RequestState_REQUEST_STATE_IN_PROGRESS {
		t.Fatalf("stale ReleaseReadyLock: %+v released=%v err=%v", stale, staleReleased, err)
	}
	released, okReleased, err := store.ReleaseReadyLock(ctx, reqID1, 1, now)
	if err != nil || !okReleased || released.State != pb.RequestState_REQUEST_STATE_PENDING || released.ActiveDeviceId != nil {
		t.Fatalf("ReleaseReadyLock: %+v released=%v err=%v", released, okReleased, err)
	}
	metaRel, _ := store.GetRequestMeta(ctx, reqID1)
	if metaRel.AttemptLeaseUntil != 0 {
		t.Fatalf("expected AttemptLeaseUntil=0 after ReleaseReadyLock, got %d", metaRel.AttemptLeaseUntil)
	}

	// SnoozeRequest & ResumeSnoozedRequest.
	trig := now.Add(2 * time.Minute)
	esc := now.Add(7 * time.Minute)
	snoozed, _, err := store.SnoozeRequest(ctx, "user-req", reqID1, trig, esc, now)
	if err != nil || snoozed.State != pb.RequestState_REQUEST_STATE_SNOOZED || snoozed.GetSnoozeUntil() != trig.Unix() {
		t.Fatalf("SnoozeRequest: %+v err=%v", snoozed, err)
	}
	if _, err := store.ResumeSnoozedRequest(ctx, reqID1, now.Add(time.Minute)); !errors.Is(err, ErrInvalidState) {
		t.Fatalf("expected ErrInvalidState before trigger_at, got %v", err)
	}
	resumed, err := store.ResumeSnoozedRequest(ctx, reqID1, trig)
	if err != nil || resumed.State != pb.RequestState_REQUEST_STATE_PENDING || resumed.SnoozeUntil != nil {
		t.Fatalf("ResumeSnoozedRequest: %+v err=%v", resumed, err)
	}

	// Acquire & CompleteRequest deletes SACTREQ# pointer.
	locked, err := store.TryAcquireReadyLock(ctx, "user-req", reqID1, "dev-0", leaseUntil, now)
	if err != nil {
		t.Fatalf("re-acquire lock: %v", err)
	}
	completed, err := store.CompleteRequest(ctx, reqID1, locked.Attempt, now)
	if err != nil || completed.State != pb.RequestState_REQUEST_STATE_COMPLETED {
		t.Fatalf("CompleteRequest: %+v err=%v", completed, err)
	}
	if ddb.getRawItem(userPK("user-req"), "SACTREQ#"+reqID1) != nil {
		t.Fatal("expected SACTREQ# pointer deleted on terminal state")
	}

	// Expiry behavior: GetRequest & ListActiveRequests return EXPIRED view without mutating DB!
	const reqExpID = "req_00000000000000000000000000000102"
	recExp := &pb.AuthRequestRecord{
		Id:         reqExpID,
		UserId:     "user-req",
		HostId:     "host-req",
		State:      pb.RequestState_REQUEST_STATE_PENDING,
		CreatedAt:  now.Unix(),
		TriggerAt:  now.Unix(),
		EscalateAt: now.Add(5 * time.Minute).Unix(),
		ExpiresAt:  now.Add(1 * time.Hour).Unix(),
	}
	if err := store.CreateRequest(ctx, recExp); err != nil {
		t.Fatalf("CreateRequest exp: %v", err)
	}
	afterExp := now.Add(1 * time.Hour)

	view, err := store.GetRequest(ctx, reqExpID, afterExp)
	if err != nil || view.State != pb.RequestState_REQUEST_STATE_EXPIRED {
		t.Fatalf("expected GetRequest EXPIRED view, got %+v err=%v", view, err)
	}
	activeList, err := store.ListActiveRequests(ctx, "user-req", afterExp)
	if err != nil || len(activeList) != 0 {
		t.Fatalf("expected empty ListActiveRequests after expiry, got %+v err=%v", activeList, err)
	}
	// DB state must still be PENDING until ExpireRequest or a mutating operation runs!
	rawMeta, err := store.GetRequestMeta(ctx, reqExpID)
	if err != nil || rawMeta.Record.State != pb.RequestState_REQUEST_STATE_PENDING {
		t.Fatalf("expected DB state still PENDING in GetRequestMeta, got %+v err=%v", rawMeta, err)
	}

	// Mutating endpoints return ErrExpired on expired requests.
	for i, tc := range []struct {
		name string
		fn   func(id string) error
	}{
		{"TryAcquireReadyLock", func(id string) error {
			_, err := store.TryAcquireReadyLock(ctx, "user-req", id, "dev-0", afterExp.Add(30*time.Second), afterExp)
			return err
		}},
		{"SnoozeRequest", func(id string) error {
			_, _, err := store.SnoozeRequest(ctx, "user-req", id, afterExp.Add(time.Minute), afterExp.Add(5*time.Minute), afterExp)
			return err
		}},
		{"DenyRequest", func(id string) error { _, err := store.DenyRequest(ctx, "user-req", id, nil, afterExp); return err }},
		{"CancelRequest", func(id string) error {
			_, err := store.CancelRequest(ctx, "user-req", "host-req", id, afterExp)
			return err
		}},
		{"CompleteRequest", func(id string) error {
			_, err := store.CompleteRequest(ctx, id, 1, afterExp)
			return err
		}},
	} {
		id := fmt.Sprintf("req_%032x", 0x200+i)
		if err := store.CreateRequest(ctx, &pb.AuthRequestRecord{
			Id:         id,
			UserId:     "user-req",
			HostId:     "host-req",
			State:      pb.RequestState_REQUEST_STATE_PENDING,
			CreatedAt:  now.Unix(),
			TriggerAt:  now.Unix(),
			EscalateAt: now.Add(5 * time.Minute).Unix(),
			ExpiresAt:  now.Add(1 * time.Hour).Unix(),
		}); err != nil {
			t.Fatalf("%s create: %v", tc.name, err)
		}
		if tc.name == "CompleteRequest" {
			if _, err := store.TryAcquireReadyLock(ctx, "user-req", id, "dev-0", now.Add(30*time.Second), now); err != nil {
				t.Fatalf("lock before CompleteRequest expiry test: %v", err)
			}
		}
		if err := tc.fn(id); !errors.Is(err, ErrExpired) {
			t.Fatalf("%s: expected ErrExpired, got %v", tc.name, err)
		}
	}

	t.Run("host_changes_retry_when_app_binds_concurrently", func(t *testing.T) {
		req := proto.CloneOf(rec)
		req.Id = testReqID(250)
		if err := store.CreateRequest(ctx, req); err != nil {
			t.Fatal(err)
		}
		if _, err := store.BindHostSession(ctx, req.Id, req.HostId, "first", randomSessionNonce(t), now); err != nil {
			t.Fatal(err)
		}

		// Bind the app between the host's read and conditional write.
		raceAppBind := func(attempt uint32) {
			if _, err := store.TryAcquireReadyLock(ctx, req.UserId, req.Id, "dev", leaseUntil, now); err != nil {
				t.Fatal(err)
			}
			ddb.beforeUpdate = func() {
				if _, err := store.BindAppSession(ctx, req.Id, req.UserId, "dev", "app", attempt, leaseUntil, now); err != nil {
					t.Fatal(err)
				}
			}
		}
		raceAppBind(1)
		bound, err := store.BindHostSession(ctx, req.Id, req.HostId, "second", randomSessionNonce(t), now)
		if err != nil || bound.ReleasedAttempt != 1 || bound.Meta.Record.State != pb.RequestState_REQUEST_STATE_PENDING || bound.Meta.HostConnID != "second" {
			t.Fatalf("replace during app bind: %+v err=%v", bound, err)
		}
		raceAppBind(2)
		gone, err := store.UnbindHostSession(ctx, req.Id, "second", now)
		if err != nil || !gone.Unbound || gone.ReleasedAttempt != 2 || gone.Meta.Record.State != pb.RequestState_REQUEST_STATE_PENDING || gone.Meta.HostConnID != "" {
			t.Fatalf("disconnect during app bind: %+v err=%v", gone, err)
		}
	})
}

func TestDynamoDBStoreWithRelayServerIntegration(t *testing.T) {
	store, db := newTestDDBStore(t)
	clk := newFakeClock(time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC))
	cfg := DefaultConfig()
	cfg.EnableDevAuth = true
	notif := &recordingNotifier{}
	srv := NewServer(store, clk, notif, nil, cfg)
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	var authResp pb.AppleAuthResponse
	if code := doProto(t, srv.Handler(), http.MethodPost, "/v1/auth/apple", "", &pb.AppleAuthRequest{
		IdentityToken: "dev-token:ddb-server-sub",
		DeviceName:    "Nick MacBook",
		Platform:      pb.DevicePlatform_DEVICE_PLATFORM_MACOS,
	}, &authResp); code != http.StatusOK {
		t.Fatalf("apple sign-in status %d", code)
	}

	futureSec := clk.Now().Add(365 * 24 * time.Hour).Unix()
	if code := doProto(t, srv.Handler(), http.MethodPost, "/v1/billing/appstore/verify", authResp.DeviceToken, &pb.VerifyAppStoreTransactionRequest{
		SignedTransactionJws: "dev-jws:tx-ddb-srv:" + authResp.UserId + ":" + formatInt64(futureSec),
	}, nil); code != http.StatusOK {
		t.Fatalf("verify status %d", code)
	}

	hostToken, hostKey := pairTestHost(t, srv, authResp.DeviceToken, authResp.UserId, "host-ddb", "ddb-box")
	const reqE2EID = "req_0123456789abcdef0123456789abcde0"
	if code := doProto(t, srv.Handler(), http.MethodPost, "/v1/requests", hostToken, &pb.CreateRequestRequest{
		Id:      reqE2EID,
		Payload: dummyEnvelope(t, hostKey, reqE2EID, "host-ddb"),
	}, nil); code != http.StatusCreated {
		t.Fatalf("create request status %d", code)
	}

	// Older relays persisted escalation without an outcome. Poll, then register a device.
	row := db.items[memCompositeKey(requestPK(reqE2EID), metaSK())]
	for _, attr := range []string{"undeliverable", "alerted_devices", "rejected_pushes"} {
		delete(row, attr)
	}
	var polled pb.AuthRequestRecord
	if code := doProto(t, srv.Handler(), http.MethodGet, "/v1/requests/"+reqE2EID, hostToken, nil, &polled); code != http.StatusOK || !polled.Undeliverable {
		t.Fatalf("poll earlier request: status=%d undeliverable=%v", code, polled.Undeliverable)
	}
	for range 2 {
		code := doProto(t, srv.Handler(), "PUT", "/v1/devices/"+authResp.Device.Id+"/apns-token", authResp.DeviceToken, &pb.UpdateAPNsTokenRequest{ApnsToken: "mac"}, nil)
		if pushes, _ := notif.counts(); code != 204 || pushes != 1 {
			t.Fatalf("token update status=%d pushes=%d, want 204 and one push", code, pushes)
		}
	}

	var listResp pb.ListRequestsResponse
	if code := doProto(t, srv.Handler(), http.MethodGet, "/v1/requests", authResp.DeviceToken, nil, &listResp); code != http.StatusOK || len(listResp.Requests) != 1 ||
		listResp.Requests[0].Id != reqE2EID || listResp.Requests[0].Undeliverable || listResp.Requests[0].State != pb.RequestState_REQUEST_STATE_PENDING {
		t.Fatalf("list requests status=%d resp=%+v", code, &listResp)
	}
	if code := doProto(t, srv.Handler(), http.MethodPost, "/v1/requests/"+reqE2EID+"/ready", authResp.DeviceToken, &pb.ReadyRequest{
		DeviceId: authResp.Device.Id,
	}, nil); code != http.StatusOK {
		t.Fatalf("ready status %d", code)
	}

	// Verify deny flow works cleanly on DynamoDBStore.
	if code := doProto(t, srv.Handler(), http.MethodPost, "/v1/requests/"+reqE2EID+"/deny", authResp.DeviceToken, nil, nil); code != http.StatusOK {
		t.Fatalf("deny status %d", code)
	}
	var rec pb.AuthRequestRecord
	req := httptest.NewRequest(http.MethodGet, "/v1/requests/"+reqE2EID, nil)
	req.Header.Set("Authorization", "Bearer "+hostToken)
	w := httptest.NewRecorder()
	srv.Handler().ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("get request status %d", w.Code)
	}
	_ = proto.Unmarshal(w.Body.Bytes(), &rec)
	if rec.State != pb.RequestState_REQUEST_STATE_DENIED {
		t.Fatalf("expected DENIED state, got %v", rec.State)
	}
	if code := doProto(t, srv.Handler(), http.MethodGet, "/v1/requests/history", hostToken, nil, nil); code != http.StatusForbidden {
		t.Fatalf("host history status=%d, want 403", code)
	}
}

func TestRequestHistoryHTTP(t *testing.T) {
	ctx := context.Background()
	store, db := newTestDDBStore(t)
	db.queryPage = 2
	now := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
	srv := NewServer(store, newFakeClock(now), nil, nil, DefaultConfig())
	const path = "/v1/requests/history"
	const token = "history-device-token"
	uid, _, _, _, err := store.SignInWithApple(ctx, "history-sub", "Phone", pb.DevicePlatform_DEVICE_PLATFORM_IOS, token, e2ee.HashToken(token), now)
	if err != nil {
		t.Fatal(err)
	}
	const other = "another-account"
	if err := store.EnsureAccount(ctx, other, now.Add(time.Hour), now); err != nil {
		t.Fatal(err)
	}
	add := func(id int, user string, state pb.RequestState, created, expires time.Time) {
		t.Helper()
		reqID := testReqID(id)
		if err := store.CreateRequest(ctx, &pb.AuthRequestRecord{
			Id: reqID, UserId: user, HostId: "history-host", State: state,
			CreatedAt: created.Unix(), TriggerAt: created.Unix(), EscalateAt: created.Unix(), ExpiresAt: expires.Unix(),
			Payload: dummyEnvelope(t, make([]byte, e2ee.KeySize), reqID, "history-host"),
		}); err != nil {
			t.Fatal(err)
		}
	}
	pending, completed := pb.RequestState_REQUEST_STATE_PENDING, pb.RequestState_REQUEST_STATE_COMPLETED
	cutoff := now.Add(-7 * 24 * time.Hour)
	expires := now.Add(time.Hour)
	add(1, uid, completed, cutoff.Add(-time.Second), expires)
	add(2, uid, completed, cutoff.Add(-time.Second), expires)
	add(3, uid, pending, now, expires)
	add(4, uid, completed, cutoff, expires)
	add(5, uid, pending, now.Add(-time.Hour), now)
	add(6, other, completed, now, expires)

	if code := doProto(t, srv.Handler(), http.MethodGet, path, "", nil, nil); code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated history status=%d, want 401", code)
	}
	get := func() []*pb.AuthRequestRecord {
		t.Helper()
		var resp pb.ListRequestsResponse
		if code := doProto(t, srv.Handler(), http.MethodGet, path+"?user_id="+other, token, nil, &resp); code != http.StatusOK {
			t.Fatalf("history status=%d", code)
		}
		if err := protocol.ValidateListRequestsResponse(&resp); err != nil {
			t.Fatal(err)
		}
		return resp.Requests
	}
	got := get()
	if len(got) != 2 || got[0].Id != testReqID(5) || got[0].State != pb.RequestState_REQUEST_STATE_EXPIRED ||
		got[0].GetResolvedAt() != now.Unix() || got[1].Id != testReqID(4) || got[1].ResolvedAt != nil {
		t.Fatalf("history should show derived expiry and the legacy record on the cutoff: %v", got)
	}
	if meta, err := store.GetRequestMeta(ctx, testReqID(5)); err != nil || meta.Record.State != pending {
		t.Fatalf("history read changed the stored request: %v, %v", meta, err)
	}

	for id := 10; id <= 110; id++ {
		add(id, uid, completed, now.Add(-time.Second), expires)
	}
	add(111, uid, completed, now, expires)
	got = get()
	if len(got) != 100 || got[0].Id != testReqID(111) {
		t.Fatalf("history must find the newest record on the last DynamoDB page and cap at 100, got %d records", len(got))
	}
	for i, rec := range got[1:] {
		if want := testReqID(10 + i); rec.Id != want {
			t.Fatalf("history[%d] id=%q, want %q", i+1, rec.Id, want)
		}
	}
}

type hookTransactDDB struct {
	*memDynamoDB
	beforeTransact func()
}

func (h *hookTransactDDB) TransactWriteItems(ctx context.Context, params *dynamodb.TransactWriteItemsInput, optFns ...func(*dynamodb.Options)) (*dynamodb.TransactWriteItemsOutput, error) {
	if h.beforeTransact != nil {
		fn := h.beforeTransact
		h.beforeTransact = nil
		fn()
	}
	return h.memDynamoDB.TransactWriteItems(ctx, params, optFns...)
}

func TestDynamoDBStoreRound2Hardening(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)

	t.Run("getOrigTxItem_errors_propagated_on_claim_and_release", func(t *testing.T) {
		store, ddb := newTestDDBStore(t)
		tExp := now.Add(-time.Minute)
		if err := store.EnsureAccount(ctx, "user-err", time.Time{}, now); err != nil {
			t.Fatalf("EnsureAccount: %v", err)
		}
		if _, err := store.VerifyOrRestoreEntitlement(ctx, "user-err", "tx-err", "user-err", tExp, false, tExp, false, now); err != nil {
			t.Fatalf("verify: %v", err)
		}

		ddb.mu.Lock()
		ddb.failNextGetKey = memCompositeKey(origTxPK("tx-err"), metaSK())
		ddb.failNextGetErr = errors.New("ddb read timeout")
		ddb.mu.Unlock()
		if _, _, err := store.TryClaimEntitlementRequery(ctx, "user-err", "tx-err", tExp, now); err == nil {
			t.Fatal("expected TryClaimEntitlementRequery to propagate getOrigTxItem error")
		}

		claimVer, claimed, err := store.TryClaimEntitlementRequery(ctx, "user-err", "tx-err", tExp, now)
		if err != nil || !claimed {
			t.Fatalf("TryClaimEntitlementRequery: claimed=%v err=%v", claimed, err)
		}

		ddb.mu.Lock()
		ddb.failNextGetKey = memCompositeKey(origTxPK("tx-err"), metaSK())
		ddb.failNextGetErr = errors.New("ddb read timeout")
		ddb.mu.Unlock()
		if err := store.ReleaseEntitlementRequeryClaim(ctx, "user-err", "tx-err", tExp, claimVer, now); err == nil {
			t.Fatal("expected ReleaseEntitlementRequeryClaim to propagate getOrigTxItem error")
		}
	})

	t.Run("create_request_and_approve_pairing_require_account", func(t *testing.T) {
		store, _ := newTestDDBStore(t)
		if err := store.CreateRequest(ctx, &pb.AuthRequestRecord{
			Id:         "req-no-acct",
			UserId:     "missing-user",
			HostId:     "host-1",
			State:      pb.RequestState_REQUEST_STATE_PENDING,
			CreatedAt:  now.Unix(),
			TriggerAt:  now.Unix(),
			EscalateAt: now.Add(5 * time.Minute).Unix(),
			ExpiresAt:  now.Add(time.Hour).Unix(),
		}); !errors.Is(err, ErrNotFound) {
			t.Fatalf("expected ErrNotFound when creating request for missing account, got %v", err)
		}

		_, pollHash, _ := e2ee.GenerateOpaqueToken()
		_, hostTokHash, _ := e2ee.GenerateOpaqueToken()
		if err := store.CreatePairingSession(ctx, &PairingSession{
			LookupID:         "pair-no-acct",
			HostEphemeralPub: []byte("pub-1234567890123456789012345678"),
			PubMAC:           []byte("mac-1234567890123456789012345678"),
			HostName:         "box",
			PollTokenHash:    pollHash,
			ExpiresAt:        now.Add(10 * time.Minute),
		}); err != nil {
			t.Fatalf("CreatePairingSession: %v", err)
		}
		if err := store.ApprovePairingSession(ctx, "pair-no-acct", &StoredHost{
			ID:        "host-no-acct",
			UserID:    "missing-user",
			Name:      "box",
			CreatedAt: now,
		}, hostTokHash, []byte("enc"), []byte("ct"), now); !errors.Is(err, ErrNotFound) {
			t.Fatalf("expected ErrNotFound when approving pairing for missing account, got %v", err)
		}
	})

	t.Run("mismatched_active_request_pointer_isolated_in_list_and_delete", func(t *testing.T) {
		store, ddb := newTestDDBStore(t)
		if err := store.EnsureAccount(ctx, "user-iso-a", now.Add(time.Hour), now); err != nil {
			t.Fatalf("EnsureAccount A: %v", err)
		}
		if err := store.EnsureAccount(ctx, "user-iso-b", now.Add(time.Hour), now); err != nil {
			t.Fatalf("EnsureAccount B: %v", err)
		}
		if err := store.CreateRequest(ctx, &pb.AuthRequestRecord{
			Id:         "req-of-b",
			UserId:     "user-iso-b",
			HostId:     "host-b",
			State:      pb.RequestState_REQUEST_STATE_PENDING,
			CreatedAt:  now.Unix(),
			TriggerAt:  now.Unix(),
			EscalateAt: now.Add(5 * time.Minute).Unix(),
			ExpiresAt:  now.Add(time.Hour).Unix(),
		}); err != nil {
			t.Fatalf("CreateRequest B: %v", err)
		}

		// Inject a mismatched ACTREQ# pointer under user-iso-a pointing to req-of-b (with user_id=user-iso-a).
		ddb.mu.Lock()
		ddb.items[memCompositeKey(userPK("user-iso-a"), activeRequestSK("req-of-b"))] = map[string]types.AttributeValue{
			"pk":          &types.AttributeValueMemberS{Value: userPK("user-iso-a")},
			"sk":          &types.AttributeValueMemberS{Value: activeRequestSK("req-of-b")},
			"entity_type": &types.AttributeValueMemberS{Value: ddbEntityActiveReq},
			"request_id":  &types.AttributeValueMemberS{Value: "req-of-b"},
			"user_id":     &types.AttributeValueMemberS{Value: "user-iso-a"},
		}
		ddb.mu.Unlock()

		activeA, err := store.ListActiveRequests(ctx, "user-iso-a", now)
		if err != nil || len(activeA) != 0 {
			t.Fatalf("expected mismatched ACTREQ# skipped in ListActiveRequests(A), got active=%+v err=%v", activeA, err)
		}
		if ddb.getRawItem(userPK("user-iso-a"), activeRequestSK("req-of-b")) != nil {
			t.Fatal("expected mismatched ACTREQ# pointer deleted during ListActiveRequests")
		}

		// Re-inject mismatched pointer and delete user-iso-a: user-iso-b's request MUST survive!
		ddb.mu.Lock()
		ddb.items[memCompositeKey(userPK("user-iso-a"), activeRequestSK("req-of-b"))] = map[string]types.AttributeValue{
			"pk":          &types.AttributeValueMemberS{Value: userPK("user-iso-a")},
			"sk":          &types.AttributeValueMemberS{Value: activeRequestSK("req-of-b")},
			"entity_type": &types.AttributeValueMemberS{Value: ddbEntityActiveReq},
			"request_id":  &types.AttributeValueMemberS{Value: "req-of-b"},
			"user_id":     &types.AttributeValueMemberS{Value: "user-iso-a"},
		}
		ddb.mu.Unlock()
		if err := store.DeleteAccount(ctx, "user-iso-a"); err != nil {
			t.Fatalf("DeleteAccount(A): %v", err)
		}
		gotB, err := store.GetRequest(ctx, "req-of-b", now)
		if err != nil || gotB.UserId != "user-iso-b" {
			t.Fatalf("expected user-iso-b's request preserved after DeleteAccount(A), got rec=%+v err=%v", gotB, err)
		}
	})

	t.Run("webhook_resolves_new_owner_on_concurrent_restore_conflict", func(t *testing.T) {
		rawDDB := newMemDynamoDB("agent-access-test")
		hookDDB := &hookTransactDDB{memDynamoDB: rawDDB}
		store, err := NewDynamoDBStore(hookDDB, "agent-access-test")
		if err != nil {
			t.Fatalf("NewDynamoDBStore: %v", err)
		}
		baseStore, err := NewDynamoDBStore(rawDDB, "agent-access-test")
		if err != nil {
			t.Fatalf("NewDynamoDBStore base: %v", err)
		}

		if err := baseStore.EnsureAccount(ctx, "user-owner-a", time.Time{}, now); err != nil {
			t.Fatalf("EnsureAccount A: %v", err)
		}
		if err := baseStore.EnsureAccount(ctx, "user-owner-b", time.Time{}, now); err != nil {
			t.Fatalf("EnsureAccount B: %v", err)
		}
		t1 := now.Add(24 * time.Hour)
		if _, err := baseStore.VerifyOrRestoreEntitlement(ctx, "user-owner-a", "tx-race-owner", "user-owner-a", t1, false, now, false, now); err != nil {
			t.Fatalf("seed tx-race-owner on A: %v", err)
		}

		// Right before webhook ApplyEntitlementUpdate commits its TransactWriteItems for A,
		// simulate a concurrent /restore transferring tx-race-owner from A to B!
		hookDDB.beforeTransact = func() {
			if _, err := baseStore.VerifyOrRestoreEntitlement(ctx, "user-owner-b", "tx-race-owner", "user-owner-a", t1, false, now.Add(time.Second), true, now); err != nil {
				t.Errorf("concurrent restore transfer failed: %v", err)
			}
		}

		t2 := now.Add(60 * 24 * time.Hour)
		ent, err := store.ApplyEntitlementUpdate(ctx, "", "tx-race-owner", t2, false, now.Add(2*time.Second), 0, "notif-concurrent-transfer", now)
		if err != nil || !ent.Active || ent.EntitledUntil != t2.Unix() {
			t.Fatalf("expected webhook ApplyEntitlementUpdate to resolve new owner B and succeed, got ent=%+v err=%v", ent, err)
		}
		entB, _ := baseStore.GetEntitlementStatus(ctx, "user-owner-b", now)
		if !entB.Active || entB.EntitledUntil != t2.Unix() {
			t.Fatalf("expected B entitled to t2 (%d), got %+v", t2.Unix(), entB)
		}
		entA, _ := baseStore.GetEntitlementStatus(ctx, "user-owner-a", now)
		if entA.Active || entA.EntitledUntil != 0 {
			t.Fatalf("expected A inactive after transfer, got %+v", entA)
		}
	})
}

// Captured from v0.1.4 requestToDDBItem + attributevalue.MarshalMapJSON,
// using dummyEnvelope with a synthetic all-zero host key. During Option 1
// Phase 1 overlap, legacy ECS rows (lacking relay_mode="serverless") must be
// invisible to and unmodifiable by serverless direct reads and mutations.
func TestReleasedDynamoRecord(t *testing.T) {
	store, db := newTestDDBStore(t)
	raw, err := os.ReadFile("testdata/denied-v0.1.4.json")
	if err != nil {
		t.Fatal(err)
	}
	attrs, err := attributevalue.UnmarshalMapJSON(raw)
	if err != nil {
		t.Fatal(err)
	}
	db.items[memCompositeKey("REQ#example", "META")] = attrs
	if _, err := store.GetRequest(context.Background(), "example", time.Unix(200, 0)); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound for legacy ECS row without relay_mode=serverless, got %v", err)
	}

	// Verify the captured legacy payload format still decrypts cleanly when decoded directly.
	var item ddbRequestItem
	if err := attributevalue.UnmarshalMap(attrs, &item); err != nil {
		t.Fatal(err)
	}
	rec := item.toAuthRequestRecord()
	if err := protocol.ValidateRequestEnvelope(rec.Payload); err != nil {
		t.Fatal(err)
	}
	if rec.State != pb.RequestState_REQUEST_STATE_DENIED || rec.Payload.Salt != nil {
		t.Fatal("lost released denial")
	}
	key := make([]byte, 32)
	payload, err := e2ee.OpenRequestPayload(key, rec.Id, rec.HostId, rec.Payload)
	if err != nil || payload.Reason != "Authenticate GitHub CLI" {
		t.Fatalf("released payload: %v", err)
	}
	if _, err := e2ee.OpenRequestPayload(key, rec.Id, "other", rec.Payload); err == nil {
		t.Fatal("accepted swapped host")
	}
	rec.Payload.Salt = make([]byte, 32)
	if _, err := e2ee.OpenRequestPayload(key, rec.Id, rec.HostId, rec.Payload); err == nil {
		t.Fatal("retried salted failure as legacy")
	}
}

func TestDynamoDBStoreServerlessIsolatesLegacyECSRequestRows(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	store, db := newTestDDBStore(t)
	if err := store.EnsureAccount(ctx, "user-1", now.Add(time.Hour), now); err != nil {
		t.Fatal(err)
	}

	// Seed a pending legacy ECS row (no relay_mode attribute, ACTREQ# pointer).
	const legacyReqID = "req_11111111111111111111111111111111"
	legacyItem := requestToDDBItem(&pb.AuthRequestRecord{
		Id:         legacyReqID,
		UserId:     "user-1",
		HostId:     "host-1",
		State:      pb.RequestState_REQUEST_STATE_PENDING,
		CreatedAt:  now.Unix(),
		TriggerAt:  now.Unix(),
		EscalateAt: now.Add(5 * time.Minute).Unix(),
		ExpiresAt:  now.Add(24 * time.Hour).Unix(),
		Payload: &pb.SealedEnvelope{
			Version:    1,
			Salt:       bytes.Repeat([]byte{0x11}, protocol.KeySize),
			Ciphertext: bytes.Repeat([]byte{0x22}, protocol.AESGCMTagSize+4),
		},
	})
	legacyItem.RelayMode = "" // legacy ECS row
	legacyAV, err := attributevalue.MarshalMap(legacyItem)
	if err != nil {
		t.Fatal(err)
	}
	db.items[memCompositeKey(requestPK(legacyReqID), metaSK())] = legacyAV

	// Every direct read, binding, and conditional mutation must reject the legacy row with ErrNotFound / false
	// and leave its stored state untouched.
	if _, err := store.GetRequest(ctx, legacyReqID, now); !errors.Is(err, ErrNotFound) {
		t.Fatalf("GetRequest legacy: got %v, want ErrNotFound", err)
	}
	if _, err := store.GetRequestMeta(ctx, legacyReqID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("GetRequestMeta legacy: got %v, want ErrNotFound", err)
	}
	if _, err := store.TryAcquireReadyLock(ctx, "user-1", legacyReqID, "dev-1", now.Add(45*time.Second), now); !errors.Is(err, ErrNotFound) {
		t.Fatalf("TryAcquireReadyLock legacy: got %v, want ErrNotFound", err)
	}
	if _, _, err := store.SnoozeRequest(ctx, "user-1", legacyReqID, now.Add(time.Minute), now.Add(5*time.Minute), now); !errors.Is(err, ErrNotFound) {
		t.Fatalf("SnoozeRequest legacy: got %v, want ErrNotFound", err)
	}
	if _, err := store.DenyRequest(ctx, "user-1", legacyReqID, nil, now); !errors.Is(err, ErrNotFound) {
		t.Fatalf("DenyRequest legacy: got %v, want ErrNotFound", err)
	}
	if _, err := store.CancelRequest(ctx, "user-1", "host-1", legacyReqID, now); !errors.Is(err, ErrNotFound) {
		t.Fatalf("CancelRequest legacy: got %v, want ErrNotFound", err)
	}
	if _, err := store.BindHostSession(ctx, legacyReqID, "host-1", "conn-h", bytes.Repeat([]byte{0x33}, protocol.SessionNonceSize), now); !errors.Is(err, ErrNotFound) {
		t.Fatalf("BindHostSession legacy: got %v, want ErrNotFound", err)
	}
	if _, err := store.BindAppSession(ctx, legacyReqID, "user-1", "dev-1", "conn-a", 1, now.Add(45*time.Second), now); !errors.Is(err, ErrNotFound) {
		t.Fatalf("BindAppSession legacy: got %v, want ErrNotFound", err)
	}
	if _, err := store.ExpireRequest(ctx, legacyReqID, now.Add(48*time.Hour)); !errors.Is(err, ErrNotFound) {
		t.Fatalf("ExpireRequest legacy: got %v, want ErrNotFound", err)
	}
	if ok, err := store.SetRequestMacGrace(ctx, "user-1", legacyReqID, now.Add(45*time.Second).Unix(), now.Unix()); err != nil || ok {
		t.Fatalf("SetRequestMacGrace legacy: ok=%v err=%v", ok, err)
	}
	if ok, err := store.SaveDeliveryAttempt(ctx, &RequestMeta{Record: &pb.AuthRequestRecord{Id: legacyReqID}, MobileEscalated: true}); err != nil || ok {
		t.Fatalf("SaveDeliveryAttempt legacy: ok=%v err=%v", ok, err)
	}

	// Confirm the legacy row in DynamoDB remained completely unmodified (still PENDING, no bindings).
	var stored ddbRequestItem
	if err := attributevalue.UnmarshalMap(db.items[memCompositeKey(requestPK(legacyReqID), metaSK())], &stored); err != nil {
		t.Fatal(err)
	}
	if pb.RequestState(stored.State) != pb.RequestState_REQUEST_STATE_PENDING || stored.Attempt != 0 || stored.HostConnID != "" || stored.MobileEscalated {
		t.Fatalf("legacy ECS row was mutated: %+v", stored)
	}
}
