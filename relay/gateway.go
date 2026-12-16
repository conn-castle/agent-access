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

// APIGatewaySocketGateway implements SocketGateway backed by AWS API Gateway
// WebSocket Management API.
type APIGatewaySocketGateway struct {
	Client *apigatewaymanagementapi.Client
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
	return errors.As(err, &respErr) && respErr.HTTPStatusCode() == http.StatusGone
}

func (g *APIGatewaySocketGateway) PostToConnection(ctx context.Context, connID string, payload []byte) error {
	if len(payload) > protocol.MaxWebSocketFrameBytes {
		return fmt.Errorf("websocket frame exceeds %d bytes (%d bytes)", protocol.MaxWebSocketFrameBytes, len(payload))
	}
	_, err := g.Client.PostToConnection(ctx, &apigatewaymanagementapi.PostToConnectionInput{
		ConnectionId: aws.String(connID),
		Data:         payload,
	})
	if isAPIGatewayGone(err) {
		return ErrConnectionGone
	}
	return err
}

func (g *APIGatewaySocketGateway) DeleteConnection(ctx context.Context, connID string) error {
	_, err := g.Client.DeleteConnection(ctx, &apigatewaymanagementapi.DeleteConnectionInput{
		ConnectionId: aws.String(connID),
	})
	if isAPIGatewayGone(err) {
		return nil
	}
	return err
}

func (s *Server) postSocketFrame(ctx context.Context, connID string, frame *pb.RelaySocketFrame) error {
	if connID == "" {
		return nil
	}
	payload, err := protocol.EncodeRelaySocketFrame(frame)
	if err != nil {
		return err
	}
	return s.gateway.PostToConnection(ctx, connID, payload)
}
