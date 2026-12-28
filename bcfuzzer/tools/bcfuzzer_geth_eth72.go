// Standalone ETH/72 RLPx Peer Driver for BCFuzzer (GE-HA-06 BlobFetcher workload).
// Connects two real ETH/72 peers to an unmodified Geth node, announces type-3 blob
// transactions, drops one peer after GetCells is scheduled, and delivers a partial
// CellsPacket (plus an optional empty CellsPacket) to test BlobFetcher cleanup.
package main

import (
	"crypto/ecdsa"
	"encoding/json"
	"flag"
	"fmt"
	"net"
	"os"
	"time"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/crypto/kzg4844"
	"github.com/ethereum/go-ethereum/eth/protocols/eth"
	"github.com/ethereum/go-ethereum/p2p"
	"github.com/ethereum/go-ethereum/p2p/enode"
	"github.com/ethereum/go-ethereum/p2p/rlpx"
	"github.com/ethereum/go-ethereum/rlp"
)

const (
	handshakeMsg = 0x00
	discMsg      = 0x01
	pingMsg      = 0x02
	pongMsg      = 0x03
	baseProtoLen = 16
)

type protoHandshake struct {
	Version    uint64
	Name       string
	Caps       []p2p.Cap
	ListenPort uint64
	ID         []byte
	Rest       []rlp.RawValue `rlp:"tail"`
}

type eth72Peer struct {
	conn   *rlpx.Conn
	key    *ecdsa.PrivateKey
	status *eth.StatusPacket
	ethVer uint
}

func dialEth72(dest *enode.Node) (*eth72Peer, error) {
	key, err := crypto.GenerateKey()
	if err != nil {
		return nil, err
	}
	ep, ok := dest.TCPEndpoint()
	if !ok {
		return nil, fmt.Errorf("no TCP endpoint in enode")
	}
	fd, err := net.DialTimeout("tcp", ep.String(), 5*time.Second)
	if err != nil {
		return nil, err
	}
	c := rlpx.NewConn(fd, dest.Pubkey())
	c.SetDeadline(time.Now().Add(8 * time.Second))
	if _, err := c.Handshake(key); err != nil {
		c.Close()
		return nil, fmt.Errorf("rlpx handshake: %w", err)
	}
	pub := crypto.FromECDSAPub(&key.PublicKey)[1:]
	hello := &protoHandshake{
		Version: 5,
		Name:    "bcfuzzer-eth72",
		Caps: []p2p.Cap{
			{Name: "eth", Version: eth.ETH72},
		},
		ID: pub,
	}
	payload, err := rlp.EncodeToBytes(hello)
	if err != nil {
		c.Close()
		return nil, err
	}
	if _, err := c.Write(handshakeMsg, payload); err != nil {
		c.Close()
		return nil, fmt.Errorf("write hello: %w", err)
	}
	code, data, _, err := c.Read()
	if err != nil {
		c.Close()
		return nil, fmt.Errorf("read hello: %w", err)
	}
	if code != handshakeMsg {
		c.Close()
		return nil, fmt.Errorf("expected hello(0), got code=%d", code)
	}
	var remoteHello protoHandshake
	if err := rlp.DecodeBytes(data, &remoteHello); err != nil {
		c.Close()
		return nil, fmt.Errorf("decode hello: %w", err)
	}
	if remoteHello.Version >= 5 {
		c.SetSnappy(true)
	}
	var neg uint
	for _, cap := range remoteHello.Caps {
		if cap.Name == "eth" && cap.Version == eth.ETH72 {
			neg = eth.ETH72
		}
	}
	if neg != eth.ETH72 {
		c.Close()
		return nil, fmt.Errorf("remote did not advertise eth/72: %v", remoteHello.Caps)
	}

	// Read StatusPacket and echo it back
	var remoteStatus eth.StatusPacket
	for {
		c.SetReadDeadline(time.Now().Add(5 * time.Second))
		code, data, _, err := c.Read()
		if err != nil {
			c.Close()
			return nil, fmt.Errorf("read status: %w", err)
		}
		if code == pingMsg {
			c.Write(pongMsg, []byte{0xc0})
			continue
		}
		if code == discMsg {
			c.Close()
			return nil, fmt.Errorf("disconnected during status")
		}
		if code == baseProtoLen+eth.StatusMsg {
			if err := rlp.DecodeBytes(data, &remoteStatus); err != nil {
				c.Close()
				return nil, fmt.Errorf("decode status: %w", err)
			}
			break
		}
	}
	replyStatus := remoteStatus
	replyStatus.ProtocolVersion = uint32(eth.ETH72)
	sb, err := rlp.EncodeToBytes(&replyStatus)
	if err != nil {
		c.Close()
		return nil, err
	}
	if _, err := c.Write(baseProtoLen+eth.StatusMsg, sb); err != nil {
		c.Close()
		return nil, fmt.Errorf("write status: %w", err)
	}
	return &eth72Peer{conn: c, key: key, status: &replyStatus, ethVer: neg}, nil
}

func (p *eth72Peer) writeEth(code uint64, msg any) error {
	p.conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	b, err := rlp.EncodeToBytes(msg)
	if err != nil {
		return err
	}
	_, err = p.conn.Write(baseProtoLen+code, b)
	return err
}

func (p *eth72Peer) close() {
	if p != nil && p.conn != nil {
		p.conn.Close()
	}
}

type cellsWirePacket struct {
	RequestId uint64
	Hashes    []common.Hash
	Cells     [][]kzg4844.Cell
	Mask      types.CustodyBitmap
}

type summary struct {
	Rounds             int  `json:"rounds"`
	PartialDeliveries  int  `json:"partial_deliveries"`
	EmptyDeliveries    int  `json:"empty_deliveries"`
	GetCellsReceived   int  `json:"get_cells_received"`
	Eth72Negotiated    bool `json:"eth72_negotiated"`
}

func readUntilGetCells(p *eth72Peer, wait time.Duration) (*eth.GetCellsRequestPacket, error) {
	deadline := time.Now().Add(wait)
	for time.Now().Before(deadline) {
		p.conn.SetReadDeadline(deadline)
		code, data, _, err := p.conn.Read()
		if err != nil {
			return nil, err
		}
		if code == pingMsg {
			p.conn.Write(pongMsg, []byte{0xc0})
			continue
		}
		if code == discMsg {
			return nil, fmt.Errorf("peer disconnected")
		}
		if code < baseProtoLen {
			continue
		}
		ethCode := code - baseProtoLen
		switch ethCode {
		case eth.GetCellsMsg:
			var req eth.GetCellsRequestPacket
			if err := rlp.DecodeBytes(data, &req); err != nil {
				return nil, fmt.Errorf("decode GetCells: %w", err)
			}
			return &req, nil
		case eth.GetPooledTransactionsMsg:
			// Reply empty so TxFetcher does not stall or disconnect us
			var q eth.GetPooledTransactionsPacket
			if err := rlp.DecodeBytes(data, &q); err == nil {
				_ = p.writeEth(eth.PooledTransactionsMsg, &eth.PooledTransactionsRLPPacket{
					RequestId:                     q.RequestId,
					PooledTransactionsRLPResponse: eth.PooledTransactionsRLPResponse{},
				})
			}
		}
	}
	return nil, fmt.Errorf("timeout waiting for GetCells")
}

func main() {
	enodeURL := flag.String("enode", "", "target geth enode URL")
	rounds := flag.Int("rounds", 3, "number of partial-delivery rounds")
	emptyProbe := flag.Bool("empty-probe", true, "also send an empty CellsPacket reply")
	flag.Parse()

	if *enodeURL == "" {
		fmt.Fprintln(os.Stderr, "usage: bcfuzzer-geth-eth72 --enode enode://...")
		os.Exit(2)
	}
	dest, err := enode.Parse(enode.ValidSchemes, *enodeURL)
	if err != nil {
		fmt.Fprintf(os.Stderr, "parse enode: %v\n", err)
		os.Exit(1)
	}

	res := summary{Rounds: *rounds, Eth72Negotiated: true}
	fullCells := make([]kzg4844.Cell, kzg4844.CellsPerBlob) // 128 cells for 1 blob

	for r := 0; r < *rounds; r++ {
		pA, err := dialEth72(dest)
		if err != nil {
			fmt.Fprintf(os.Stderr, "round %d dial A: %v\n", r, err)
			os.Exit(1)
		}
		pC, err := dialEth72(dest)
		if err != nil {
			pA.close()
			fmt.Fprintf(os.Stderr, "round %d dial C: %v\n", r, err)
			os.Exit(1)
		}

		// Two distinct synthetic blob tx hashes per round
		h0 := crypto.Keccak256Hash([]byte(fmt.Sprintf("bcfuzz-blob-r%d-tx0", r)))
		h1 := crypto.Keccak256Hash([]byte(fmt.Sprintf("bcfuzz-blob-r%d-tx1", r)))
		ann := eth.NewPooledTransactionHashesPacket72{
			Types:  []byte{types.BlobTxType, types.BlobTxType},
			Sizes:  []uint32{131072, 131072},
			Hashes: []common.Hash{h0, h1},
			Mask:   types.CustodyBitmapAll,
		}
		if err := pA.writeEth(eth.NewPooledTransactionHashesMsg, &ann); err != nil {
			pA.close()
			pC.close()
			fmt.Fprintf(os.Stderr, "round %d announce A: %v\n", r, err)
			os.Exit(1)
		}
		if err := pC.writeEth(eth.NewPooledTransactionHashesMsg, &ann); err != nil {
			pA.close()
			pC.close()
			fmt.Fprintf(os.Stderr, "round %d announce C: %v\n", r, err)
			os.Exit(1)
		}

		// Wait concurrently for whichever peer receives GetCells
		type gotReq struct {
			who string
			req *eth.GetCellsRequestPacket
			err error
		}
		ch := make(chan gotReq, 2)
		go func() {
			req, err := readUntilGetCells(pA, 4*time.Second)
			ch <- gotReq{"A", req, err}
		}()
		go func() {
			req, err := readUntilGetCells(pC, 4*time.Second)
			ch <- gotReq{"C", req, err}
		}()

		first := <-ch
		if first.err != nil || first.req == nil {
			second := <-ch
			if second.err == nil && second.req != nil {
				first = second
			}
		}
		if first.err != nil || first.req == nil {
			pA.close()
			pC.close()
			continue
		}
		res.GetCellsReceived++

		var responder, dropped *eth72Peer
		if first.who == "A" {
			responder, dropped = pA, pC
		} else {
			responder, dropped = pC, pA
		}
		// Drop the alternate source BEFORE partial delivery so the undelivered hash has 0 remaining sources!
		dropped.close()
		time.Sleep(150 * time.Millisecond)

		// Deliver ONLY the LAST requested hash (partial delivery: index 0 is undelivered and unrecoverable!)
		delivHash := first.req.Hashes[len(first.req.Hashes)-1]
		numIdx := len(first.req.Mask.Indices())
		cellsForOne := fullCells[:numIdx]
		reply := cellsWirePacket{
			RequestId: first.req.RequestId,
			Hashes:    []common.Hash{delivHash},
			Cells:     [][]kzg4844.Cell{cellsForOne},
			Mask:      first.req.Mask,
		}
		if err := responder.writeEth(eth.CellsMsg, &reply); err == nil {
			res.PartialDeliveries++
		}
		time.Sleep(250 * time.Millisecond)
		responder.close()
		time.Sleep(150 * time.Millisecond)
	}

	if *emptyProbe {
		pE, err := dialEth72(dest)
		if err == nil {
			hE := crypto.Keccak256Hash([]byte("bcfuzz-blob-empty-reply"))
			ann := eth.NewPooledTransactionHashesPacket72{
				Types:  []byte{types.BlobTxType},
				Sizes:  []uint32{131072},
				Hashes: []common.Hash{hE},
				Mask:   types.CustodyBitmapAll,
			}
			_ = pE.writeEth(eth.NewPooledTransactionHashesMsg, &ann)
			if req, err := readUntilGetCells(pE, 4*time.Second); err == nil && req != nil {
				res.GetCellsReceived++
				emptyReply := cellsWirePacket{
					RequestId: req.RequestId,
					Hashes:    []common.Hash{},
					Cells:     [][]kzg4844.Cell{},
					Mask:      req.Mask,
				}
				if err := pE.writeEth(eth.CellsMsg, &emptyReply); err == nil {
					res.EmptyDeliveries++
				}
				// Stay connected 1.5s so metrics capture blocked request slot before closing
				time.Sleep(1500 * time.Millisecond)
			}
			pE.close()
		}
	}

	out, _ := json.Marshal(res)
	fmt.Println(string(out))
}
