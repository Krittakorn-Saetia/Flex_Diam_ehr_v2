// Package main — FLEX-DIAM chaincode.
//
// Implements the minimum on-chain state needed for the Fig 4 epoch-advancement
// measurement and the Fig 5 DAC-commitment recording:
//
//   - Epoch counter   (eq 39 of the paper, Phase 1 Step 5 of Revocation Mgmt)
//   - Revocation list (eq 38)
//   - DAC registry    (eq 25-26, stored as opaque JSON; signature was already
//                      verified off-chain by the smart contract in eq 27)
//
// Deployed as chaincode-as-a-service (ccaas) so the peer never invokes a
// builder container — sidesteps the docker-in-docker broken-pipe issue from
// Day 1.
package main

import (
	"encoding/json"
	"fmt"
	"strconv"

	"github.com/hyperledger/fabric-contract-api-go/contractapi"
)

const (
	epochKey  = "epoch"
	rlPrefix  = "rl_"
	dacPrefix = "dac_"
)

// FlexContract is the chaincode contract for FLEX-DIAM.
type FlexContract struct {
	contractapi.Contract
}

// Init sets epoch = 0. Idempotent: re-running won't overwrite an existing value.
func (s *FlexContract) Init(ctx contractapi.TransactionContextInterface) error {
	existing, err := ctx.GetStub().GetState(epochKey)
	if err != nil {
		return fmt.Errorf("Init read epoch: %w", err)
	}
	if existing != nil {
		return nil // already initialized
	}
	return ctx.GetStub().PutState(epochKey, []byte("0"))
}

// AdvanceEpoch increments the epoch counter and returns the new value.
// This is the cost-dominant op for Fig 4's FLEX-DIAM column.
func (s *FlexContract) AdvanceEpoch(ctx contractapi.TransactionContextInterface) (int, error) {
	bytes, err := ctx.GetStub().GetState(epochKey)
	if err != nil {
		return 0, fmt.Errorf("read epoch: %w", err)
	}
	current := 0
	if bytes != nil {
		current, err = strconv.Atoi(string(bytes))
		if err != nil {
			return 0, fmt.Errorf("parse epoch %q: %w", string(bytes), err)
		}
	}
	next := current + 1
	if err := ctx.GetStub().PutState(epochKey, []byte(strconv.Itoa(next))); err != nil {
		return 0, fmt.Errorf("put epoch: %w", err)
	}
	return next, nil
}

// GetEpoch reads the current epoch without mutation.
func (s *FlexContract) GetEpoch(ctx contractapi.TransactionContextInterface) (int, error) {
	bytes, err := ctx.GetStub().GetState(epochKey)
	if err != nil {
		return 0, err
	}
	if bytes == nil {
		return 0, nil
	}
	return strconv.Atoi(string(bytes))
}

// RegisterRevocation adds a DID (or attribute, or domain) to the revocation list (eq 38).
func (s *FlexContract) RegisterRevocation(
	ctx contractapi.TransactionContextInterface,
	revID string,
) error {
	if revID == "" {
		return fmt.Errorf("revID must be non-empty")
	}
	return ctx.GetStub().PutState(rlPrefix+revID, []byte("1"))
}

// RevokeBatch registers a batch of revocations AND advances the epoch in one
// transaction (BatchZKP paper eqs: RL <- RL ∪ RevIDs, then Epoch <- Epoch+1).
// This is FLEX-DIAM's bulk-revocation path measured in Fig 3: the cost of
// revoking N users is a single submit->commit regardless of N, because epoch
// advancement — not per-user state surgery — is what invalidates credentials.
// Returns the new epoch.
func (s *FlexContract) RevokeBatch(
	ctx contractapi.TransactionContextInterface,
	revIDsJSON string,
) (int, error) {
	var ids []string
	if err := json.Unmarshal([]byte(revIDsJSON), &ids); err != nil {
		return 0, fmt.Errorf("RevokeBatch: bad ids JSON: %w", err)
	}
	if len(ids) == 0 {
		return 0, fmt.Errorf("RevokeBatch: empty id list")
	}
	for _, id := range ids {
		if id == "" {
			return 0, fmt.Errorf("RevokeBatch: empty id in list")
		}
		if err := ctx.GetStub().PutState(rlPrefix+id, []byte("1")); err != nil {
			return 0, fmt.Errorf("RevokeBatch: put %s: %w", id, err)
		}
	}
	return s.AdvanceEpoch(ctx)
}

// IsRevoked is the revocation check used in eq 17 (Validrev).
func (s *FlexContract) IsRevoked(
	ctx contractapi.TransactionContextInterface,
	revID string,
) (bool, error) {
	bytes, err := ctx.GetStub().GetState(rlPrefix + revID)
	if err != nil {
		return false, err
	}
	return bytes != nil, nil
}

// IssueDAC stores a DAC commitment (the DAC body as JSON). The smart contract
// has already verified the off-chain signature (eq 26-27); this records the
// audit trail (eq 33).
func (s *FlexContract) IssueDAC(
	ctx contractapi.TransactionContextInterface,
	dacID string,
	dacJSON string,
) error {
	if dacID == "" {
		return fmt.Errorf("dacID must be non-empty")
	}
	return ctx.GetStub().PutState(dacPrefix+dacID, []byte(dacJSON))
}

// GetDAC retrieves a stored DAC commitment.
func (s *FlexContract) GetDAC(
	ctx contractapi.TransactionContextInterface,
	dacID string,
) (string, error) {
	bytes, err := ctx.GetStub().GetState(dacPrefix + dacID)
	if err != nil {
		return "", err
	}
	if bytes == nil {
		return "", fmt.Errorf("DAC %s not found", dacID)
	}
	return string(bytes), nil
}
