package relay

import (
	"context"
	"errors"
	"fmt"
	"net/http"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/apigatewaymanagementapi"
	"github.com/aws/aws-sdk-go-v2/service/apigatewaymanagementapi/types"
	smithyhttp "github.com/aws/smithy-go/transport/http"
	"github.com/conn-castle/agent-access/protocol"
	pb "github.com/conn-castle/agent-access/protocol/gen/go/agentaccessv1"
)

// ErrConnectionGone indicates that the target WebSocket connection no longer
// exists (HTTP 410 Gone from API Gateway Management API or local equivalent).
var ErrConnectionGone = errors.New("websocket connection gone")

// SocketGateway sends frames to or forcibly disconnects WebSocket clients.
type SocketGateway interface {
	PostToConnection(ctx context.Context, connID string, payload []byte) error
	DeleteConnection(ctx context.Context, connID string) error
}

// APIGatewayManagementAPI defines the subset of the AWS API Gateway Management
// API v2 client used by APIGatewaySocketGateway.
type APIGatewayManagementAPI interface {
	PostToConnection(ctx context.Context, params *apigatewaymanagementapi.PostToConnectionInput, optFns ...func(*apigatewaymanagementapi.Options)) (*apigatewaymanagementapi.PostToConnectionOutput, error)
	DeleteConnection(ctx context.Context, params *apigatewaymanagementapi.DeleteConnectionInput, optFns ...func(*apigatewaymanagementapi.Options)) (*apigatewaymanagementapi.DeleteConnectionOutput, error)
}

var _ APIGatewayManagementAPI = (*apigatewaymanagementapi.Client)(nil)

// APIGatewaySocketGateway implements SocketGateway backed by AWS API Gateway
// WebSocket Management API.
type APIGatewaySocketGateway struct {
	client APIGatewayManagementAPI
}

var _ SocketGateway = (*APIGatewaySocketGateway)(nil)

// NewAPIGatewaySocketGateway wraps an API Gateway Management API client.
func NewAPIGatewaySocketGateway(client APIGatewayManagementAPI) (*APIGatewaySocketGateway, error) {
	if client == nil {
		return nil, errors.New("apigateway management client is required")
	}
	return &APIGatewaySocketGateway{client: client}, nil
}

func isAPIGatewayGone(err error) bool {
	if err == nil {
		return false
	}
	var gone *types.GoneException
	if errors.As(err, &gone) {
		return true
	}
	var respErr *smithyhttp.ResponseError
	if errors.As(err, &respErr) && respErr.HTTPStatusCode() == http.StatusGone {
		return true
	}
	return false
}

func (g *APIGatewaySocketGateway) PostToConnection(ctx context.Context, connID string, payload []byte) error {
	if len(payload) > protocol.MaxWebSocketFrameBytes {
		return fmt.Errorf("websocket frame exceeds %d bytes (%d bytes)", protocol.MaxWebSocketFrameBytes, len(payload))
	}
	_, err := g.client.PostToConnection(ctx, &apigatewaymanagementapi.PostToConnectionInput{
		ConnectionId: aws.String(connID),
		Data:         payload,
	})
	if isAPIGatewayGone(err) {
		return ErrConnectionGone
	}
	return err
}

func (g *APIGatewaySocketGateway) DeleteConnection(ctx context.Context, connID string) error {
	_, err := g.client.DeleteConnection(ctx, &apigatewaymanagementapi.DeleteConnectionInput{
		ConnectionId: aws.String(connID),
	})
	if isAPIGatewayGone(err) {
		return nil
	}
	return err
}

// PostSocketFrame validates, encodes, and posts a RelaySocketFrame to connID.
func PostSocketFrame(ctx context.Context, gw SocketGateway, connID string, frame *pb.RelaySocketFrame) error {
	if gw == nil || connID == "" {
		return nil
	}
	payload, err := protocol.EncodeRelaySocketFrame(frame)
	if err != nil {
		return err
	}
	return gw.PostToConnection(ctx, connID, payload)
}
