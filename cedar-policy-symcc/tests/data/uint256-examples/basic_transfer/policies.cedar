// The owner may transfer, within the account's per-transfer limit if it has one.
@id("owner-transfer")
permit (principal, action == Action::"transfer", resource)
when { resource.owner == principal }
unless {
  resource has limits &&
  resource.limits has perTransfer &&
  context.tx.value > resource.limits.perTransfer
};

// Frozen accounts cannot send.
@id("frozen")
forbid (principal, action, resource)
when { resource has frozen && resource.frozen };

// 10 ETH or more needs a cosigned high-value approval.
@id("high-value-cosign")
forbid (principal, action == Action::"transfer", resource)
when { context.tx.value >= uint256("10000000000000000000") }
unless {
  context.tx has approvals &&
  context.tx.approvals has highValue &&
  context.tx.approvals.highValue.cosigned
};

// No transfer above the remaining daily allowance, when one is set.
@id("daily-limit")
forbid (principal, action == Action::"transfer", resource)
when {
  resource has limits &&
  resource.limits has daily &&
  resource.limits.daily has remaining &&
  context.tx.value > resource.limits.daily.remaining
};

// Fee cap: max fee per gas above 100 gwei is refused.
@id("fee-cap")
forbid (principal, action, resource)
when {
  context.tx has fee &&
  context.tx.fee has maxFeePerGas &&
  context.tx.fee.maxFeePerGas > uint256("0x174876e800")
};

// Spending beyond an ERC-20 allowance is refused, unless the allowance is the
// infinite-allowance sentinel 2^256-1.
@id("allowance")
forbid (principal, action == Action::"transfer", resource)
when {
  context has allowance &&
  context.allowance has remaining &&
  context.tx.value > context.allowance.remaining &&
  context.allowance.remaining != uint256("0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff")
};

// Treasury members may transfer or approve up to their quorum threshold,
// given enough approvals.
@id("treasury-quorum")
permit (principal in Group::"treasury", action, resource)
when {
  principal has approvalPolicy &&
  principal.approvalPolicy has quorum &&
  principal.approvalPolicy.quorum has minApprovals &&
  context.tx has approvals &&
  context.tx.value <= principal.approvalPolicy.quorum.threshold &&
  context.tx.approvals.count >= principal.approvalPolicy.quorum.minApprovals
};
