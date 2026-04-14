// Package main implements network communication and message handling for distributed nodes.
//
// TCP message format: [4-byte length (big-endian)][JSON message data]
// Each node runs a TCP server and handles incoming messages via a dispatcher.
package internal

import (
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net"
)

// ═══════════════════════════════════════════════════════════════════════════
// TCP Communication
// ═══════════════════════════════════════════════════════════════════════════

// SendTCPMessage sends a message to a TCP address and waits for response.
// Message format: [4 bytes length (big-endian)][N bytes data]
func SendTCPMessage(address string, data []byte) ([]byte, error) {
	// Connect to server
	conn, err := net.Dial("tcp", address)
	if err != nil {
		return nil, fmt.Errorf("connection failed: %w", err)
	}
	defer conn.Close()

	// Send message length (4 bytes, big-endian)
	length := uint32(len(data))
	if err := binary.Write(conn, binary.BigEndian, length); err != nil {
		return nil, fmt.Errorf("failed to send length: %w", err)
	}

	// Send message data
	if _, err := conn.Write(data); err != nil {
		return nil, fmt.Errorf("failed to send data: %w", err)
	}

	// Read response length
	var responseLength uint32
	if err := binary.Read(conn, binary.BigEndian, &responseLength); err != nil {
		return nil, fmt.Errorf("failed to read response length: %w", err)
	}

	// Read response data
	responseData := make([]byte, responseLength)
	if _, err := io.ReadFull(conn, responseData); err != nil {
		return nil, fmt.Errorf("failed to read response: %w", err)
	}

	return responseData, nil
}

// StartTCPServer starts a TCP server and handles incoming messages.
// The handler function processes each message and returns a response.
func StartTCPServer(port string, handler func([]byte) []byte) error {
	listener, err := net.Listen("tcp", port)
	if err != nil {
		return fmt.Errorf("failed to start server: %w", err)
	}
	defer listener.Close()

	fmt.Printf("TCP server listening on %s\n", port)

	for {
		conn, err := listener.Accept()
		if err != nil {
			fmt.Printf("Connection error: %v\n", err)
			continue
		}

		// Handle connection in goroutine
		go handleConnection(conn, handler)
	}
}

// handleConnection handles a single TCP connection.
func handleConnection(conn net.Conn, handler func([]byte) []byte) {
	defer conn.Close()

	// Read message length
	var length uint32
	if err := binary.Read(conn, binary.BigEndian, &length); err != nil {
		fmt.Printf("Failed to read length: %v\n", err)
		return
	}

	// Validate length (prevent DoS)
	if length > 100*1024*1024 { // 100 MB max
		fmt.Printf("Message too large: %d bytes\n", length)
		return
	}

	// Read message data
	data := make([]byte, length)
	if _, err := io.ReadFull(conn, data); err != nil {
		fmt.Printf("Failed to read data: %v\n", err)
		return
	}

	// Process message
	response := handler(data)

	// Send response length
	responseLength := uint32(len(response))
	if err := binary.Write(conn, binary.BigEndian, responseLength); err != nil {
		fmt.Printf("Failed to send response length: %v\n", err)
		return
	}

	// Send response data
	if _, err := conn.Write(response); err != nil {
		fmt.Printf("Failed to send response: %v\n", err)
		return
	}
}

// ═══════════════════════════════════════════════════════════════════════════
// Network Node - Distributed Mode
// ═══════════════════════════════════════════════════════════════════════════

// NetworkNode wraps a Node with network capabilities.
type NetworkNode struct {
	*Node
	address string
}

// NewNetworkNode creates a node for network mode.
func NewNetworkNode(id, role string, circuits *Circuits) (*NetworkNode, error) {
	var node *Node
	var err error

	if role == "auctioneer" {
		// Create ledger for auctioneer
		ledger := NewLedger()
		ledger.SetCircuits(circuits)
		node, err = NewAuctioneerNode(id, circuits, ledger)
	} else {
		// Participant starts with zero balance (will be set via command)
		node, err = NewParticipantNode(id, "", big.NewInt(0), big.NewInt(0), circuits, nil)
	}

	if err != nil {
		return nil, err
	}

	return &NetworkNode{Node: node}, nil
}

// StartServer starts the TCP server and begins handling messages.
func (n *NetworkNode) StartServer(port string) error {
	handler := func(data []byte) []byte {
		response, err := n.handleMessage(data)
		if err != nil {
			return []byte(fmt.Sprintf(`{"error": "%s"}`, err.Error()))
		}
		return response
	}

	return StartTCPServer(port, handler)
}

// handleMessage routes incoming messages to appropriate handlers.
func (n *NetworkNode) handleMessage(data []byte) ([]byte, error) {
	var cmd Command
	if err := DeserializeCommand(data, &cmd); err != nil {
		return nil, fmt.Errorf("invalid message format: %w", err)
	}

	switch cmd.Type {
	case CmdGetPublicKeys:
		return n.handleGetPublicKeys()
	case CmdInitialize:
		return n.handleInitialize(cmd.Payload)
	case CmdSubmitOrder:
		return n.handleSubmitOrder(cmd.Payload)
	case CmdAcceptRegistrations:
		return n.handleAcceptRegistration(cmd.Payload)
	case CmdExecuteAuction:
		return n.handleExecuteAuction(cmd.Payload)
	default:
		return nil, fmt.Errorf("unknown command type: %s", cmd.Type)
	}
}

// Message handlers
func (n *NetworkNode) handleGetPublicKeys() ([]byte, error) {
	dhPub := n.GetPublicKey()
	response := map[string]interface{}{
		"dh_public": map[string]string{
			"x": dhPub.X.String(),
			"y": dhPub.Y.String(),
		},
	}
	return SerializeJSON(response)
}

func (n *NetworkNode) handleInitialize(payload []byte) ([]byte, error) {
	var params struct {
		Coins  string `json:"coins"`
		Energy string `json:"energy"`
	}
	if err := DeserializeJSON(payload, &params); err != nil {
		return nil, err
	}

	coins := new(big.Int)
	coins.SetString(params.Coins, 10)
	energy := new(big.Int)
	energy.SetString(params.Energy, 10)

	n.coins = coins
	n.energy = energy

	if err := n.Initialize(); err != nil {
		return nil, err
	}

	return []byte(`{"status": "initialized"}`), nil
}

func (n *NetworkNode) handleSubmitOrder(payload []byte) ([]byte, error) {
	var orderData struct {
		Type     int    `json:"type"`
		Price    string `json:"price"`
		Quantity string `json:"quantity"`
	}
	if err := DeserializeJSON(payload, &orderData); err != nil {
		return nil, err
	}

	price := new(big.Int)
	price.SetString(orderData.Price, 10)
	quantity := new(big.Int)
	quantity.SetString(orderData.Quantity, 10)

	order := Order{
		Type:     OrderType(orderData.Type),
		Price:    price,
		Quantity: quantity,
	}

	registration, err := n.SubmitOrder(order)
	if err != nil {
		return nil, err
	}

	return SerializeRegistration(registration)
}

func (n *NetworkNode) handleAcceptRegistration(payload []byte) ([]byte, error) {
	reg, err := DeserializeRegistration(payload)
	if err != nil {
		return nil, err
	}

	if err := n.AcceptRegistration(reg); err != nil {
		return nil, err
	}

	return []byte(`{"status": "accepted"}`), nil
}

func (n *NetworkNode) handleExecuteAuction(payload []byte) ([]byte, error) {
	var params struct {
		Roles map[int]int `json:"roles"`
	}
	if err := DeserializeJSON(payload, &params); err != nil {
		return nil, err
	}

	roles := make(map[int]OrderType)
	for k, v := range params.Roles {
		roles[k] = OrderType(v)
	}

	result, err := n.ExecuteAuction(roles)
	if err != nil {
		return nil, err
	}

	return SerializeJSON(result)
}

// SerializeJSON marshals any value to JSON bytes.
func SerializeJSON(v interface{}) ([]byte, error) {
	return json.Marshal(v)
}

// DeserializeJSON unmarshals JSON bytes into a value.
func DeserializeJSON(data []byte, v interface{}) error {
	return json.Unmarshal(data, v)
}
