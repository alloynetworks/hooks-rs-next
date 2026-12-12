//! Rewards on a schedule: every time the account's Cron fires, claim the
//! account's Xahau rewards.
//!
//! The hook emits a ClaimReward for its own account. The first one opts the
//! account in; after that rewards can be claimed every 30 days, 2 hours and
//! 13 minutes (2,599,980 seconds), and a CronSet raises the Cron that often.
//!
//! Install on: Cron, with the collect flag.
//!
//! Setup:
//! 1. AccountSet, set flag 11: lets hooks on the account run on
//!    transactions that only touch it, such as its Cron.
//! 2. Install the hook, firing on Cron only, with the collect flag.
//! 3. CronSet: start time 0 if the account never opted in to rewards,
//!    otherwise its next claim time; delay 2603580 seconds (the claim
//!    interval plus an hour); repeat up to 256 times.
//!
//! To stop: CronSet that removes the schedule, remove the hook, AccountSet
//! clear flag 11.
//!
//! After <https://github.com/Ekiserrepe/cron-claimreward-xahau> by
//! Ekiserrepe, which credits Denis Angell and Satish of XRPL Labs for the
//! original hook. Written for this crate from the ClaimReward transaction
//! format; no code is taken from that repository.
#![no_std]
#![no_main]

use hooks_rs_next::prelude::*;

#[no_mangle]
pub extern "C" fn cbak(_: u32) -> i64 {
    accept(b"claim_reward_cron: callback done", 0)
}

#[no_mangle]
pub extern "C" fn hook(_: u32) -> i64 {
    guard!(1);
    etxn::reserve(1).or_rollback(b"claim_reward_cron: could not reserve an emit");

    let txn = buffer!(txn::CLAIM_REWARD_SIZE);
    let len = txn::claim_reward(txn).or_rollback(b"claim_reward_cron: could not build the claim");
    etxn::emit(&txn[..len.min(txn::CLAIM_REWARD_SIZE)])
        .or_rollback(b"claim_reward_cron: could not emit the claim");
    accept(b"claim_reward_cron: claim emitted", 0)
}
