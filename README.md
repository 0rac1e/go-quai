# Quai Client

A minimal Go client library for interacting with Quai Network nodes via RPC.

## Overview

This is a streamlined version of the go-quai codebase, containing only the essential packages needed for:
- Sending transactions to Quai Network
- Querying blockchain state
- Interacting with smart contracts

## Installation

```go
go get github.com/dominant-strategies/go-quai
```

## Usage

### Basic Client Usage

```go
package main

import (
    "context"
    "log"
    
    "github.com/dominant-strategies/go-quai/quaiclient/ethclient"
)

func main() {
    // Connect to a Quai node
    client, err := ethclient.Dial("http://localhost:8545")
    if err != nil {
        log.Fatal(err)
    }
    defer client.Close()
    
    // Get the current block number
    blockNumber, err := client.BlockNumber(context.Background())
    if err != nil {
        log.Fatal(err)
    }
    log.Printf("Current block: %d", blockNumber)
}
```

### Sending Transactions

```go
// Get the nonce for the sender
nonce, err := client.PendingNonceAt(ctx, fromAddress)

// Get suggested gas price  
gasPrice, err := client.SuggestGasPrice(ctx)

// Create and sign transaction
tx := types.NewTransaction(nonce, toAddress, value, gasLimit, gasPrice, data)
signedTx, err := types.SignTx(tx, types.NewEIP155Signer(chainID), privateKey)

// Send transaction
err = client.SendTransaction(ctx, signedTx)
```

## Package Structure

```
.
├── quaiclient/         # RPC client implementations
│   └── ethclient/      # Ethereum-compatible client API
├── common/             # Common types and utilities
├── core/types/         # Transaction and block types  
├── crypto/             # Cryptographic functions
├── rlp/                # RLP encoding/decoding
├── rpc/                # JSON-RPC client
├── log/                # Logging utilities
└── params/             # Network parameters
```

## API Reference

### ethclient.Client

Key methods:
- `Dial(url)` - Connect to RPC endpoint
- `BlockByNumber(ctx, number)` - Get block by number
- `BlockByHash(ctx, hash)` - Get block by hash
- `TransactionByHash(ctx, hash)` - Get transaction
- `TransactionReceipt(ctx, hash)` - Get transaction receipt
- `BalanceAt(ctx, address, block)` - Get account balance
- `NonceAt(ctx, address, block)` - Get account nonce
- `PendingNonceAt(ctx, address)` - Get pending nonce
- `SuggestGasPrice(ctx)` - Get suggested gas price
- `EstimateGas(ctx, msg)` - Estimate gas for call
- `CallContract(ctx, msg, block)` - Execute contract call
- `SendTransaction(ctx, tx)` - Send signed transaction

## License

This software is licensed under the GNU General Public License, Version 3. See [LICENSE](LICENSE) for details.
