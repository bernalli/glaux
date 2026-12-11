// SPDX-License-Identifier: MIT

/**
 * Public interface of recovery: the Recovery Descriptor (parse, serialize, validate, merge), the chain evidence of an
 * account (pinned block, clone check, event decoders, transaction artifacts), the reconstruction of its history from
 * the chain alone and the authenticated discovery of accounts.
 */

export {
  type BirthRecord,
  type DeploymentRef,
  type DerivedHistoryState,
  type MergeDescriptorOptions,
  type NetworkSnapshot,
  type PqChangeRecord,
  type RecoveryDescriptor,
  type TxAnchor,
  type UpdateOpName,
  type UpdateRecord,
  type ValidateDescriptorOptions,
  DEFAULT_PROTOCOL_VERSION,
  DESCRIPTOR_SCHEMA,
  mergeRecoveryDescriptors,
  parseChangeCertificate,
  parseRecoveryDescriptor,
  serializeRecoveryDescriptor,
  validateDeployment,
  validateRecoveryDescriptor,
} from "./descriptor.js";

export {
  type ConfiguredEvent,
  type UpgradedEvent,
  type ExtractedCall,
  type KeyChangedEvent,
  type OnChainState,
  type PinnedBlock,
  type PqChangedEvent,
  type RpcLog,
  type RpcTx,
  type TxArtifacts,
  type UserOpArtifacts,
  MULTICALL3,
  decodeConfiguredLog,
  decodeMigratedLog,
  decodeModuleChangedLog,
  type MigratedEvent,
  type ModuleChangedEvent,
  decodeUpgradedLog,
  decodeKeyChangedLog,
  decodePqChangedLog,
  decodeUserOpEventSuccess,
  extractMulticallInnerCalls,
  extractTxArtifacts,
  resolvePinnedBlock,
  settleUserOps,
  userOpOutcomes,
  verifyCloneAtBlock,
} from "./events.js";

export {
  type ChainAccountView,
  type DiscoverOptions,
  type DiscoveryCandidate,
  type DiscoveryMetrics,
  type DiscoveryResult,
  type ReconstructChainOptions,
  type SlotHashCandidate,
  type SlotHashDiscoveryMetrics,
  type SlotHashDiscoveryResult,
  discoverAccount,
  discoverAccountsBySlotHash,
  discoverAccountsByTopic0,
  reconstructChainState,
  reconstructWithDescriptor,
} from "./chain.js";

export * from "./backup.js";
export * from "./fanout.js";
export * from "../guards/rpId.js";
export * from "../intent/verifier.js";
