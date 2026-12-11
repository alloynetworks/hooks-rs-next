//! Constants from the official headers: field codes (`sfcodes.h`),
//! transaction types (`tts.h`) and keylet types (`hookapi.h`).

/// Serialized field codes: `(type << 16) + field`.
#[allow(non_upper_case_globals)]
pub mod sf {
    macro_rules! sf {
        ($($ty:literal => { $($name:ident = $n:literal),* $(,)? })*) => {
            $($(pub const $name: u32 = ($ty << 16) + $n;)*)*
        };
    }

    sf! {
        16 => {
            CloseResolution = 1, Method = 2, TransactionResult = 3, Scale = 4, AssetScale = 5,
            TickSize = 16, UNLModifyDisabling = 17, HookResult = 18, WasLockingChainSend = 19,
        }
        1 => {
            LedgerEntryType = 1, TransactionType = 2, SignerWeight = 3, TransferFee = 4,
            TradingFee = 5, DiscountedFee = 6, Version = 16, HookStateChangeCount = 17,
            HookEmitCount = 18, HookExecutionIndex = 19, HookApiVersion = 20, HookStateScale = 21,
            LedgerFixType = 22, EntropyCount = 99, EntropyDenominator = 100,
        }
        2 => {
            NetworkID = 1, Flags = 2, SourceTag = 3, Sequence = 4, PreviousTxnLgrSeq = 5,
            LedgerSequence = 6, CloseTime = 7, ParentCloseTime = 8, SigningTime = 9,
            Expiration = 10, TransferRate = 11, WalletSize = 12, OwnerCount = 13,
            DestinationTag = 14, LastUpdateTime = 15, HighQualityIn = 16, HighQualityOut = 17,
            LowQualityIn = 18, LowQualityOut = 19, QualityIn = 20, QualityOut = 21,
            StampEscrow = 22, BondAmount = 23, LoadFee = 24, OfferSequence = 25,
            FirstLedgerSequence = 26, LastLedgerSequence = 27, TransactionIndex = 28,
            OperationLimit = 29, ReferenceFeeUnits = 30, ReserveBase = 31, ReserveIncrement = 32,
            SetFlag = 33, ClearFlag = 34, SignerQuorum = 35, CancelAfter = 36, FinishAfter = 37,
            SignerListID = 38, SettleDelay = 39, TicketCount = 40, TicketSequence = 41,
            NFTokenTaxon = 42, MintedNFTokens = 43, BurnedNFTokens = 44, HookStateCount = 45,
            EmitGeneration = 46, VoteWeight = 48, LockCount = 49, FirstNFTokenSequence = 50,
            OracleDocumentID = 51, StartTime = 93, RepeatCount = 94, DelaySeconds = 95,
            XahauActivationLgrSeq = 96, ImportSequence = 97, RewardTime = 98, RewardLgrFirst = 99,
            RewardLgrLast = 100, AppLoaderSequence = 101,
        }
        3 => {
            IndexNext = 1, IndexPrevious = 2, BookNode = 3, OwnerNode = 4, BaseFee = 5,
            ExchangeRate = 6, LowNode = 7, HighNode = 8, DestinationNode = 9, Cookie = 10,
            ServerVersion = 11, NFTokenOfferNode = 12, EmitBurden = 13, HookInstructionCount = 17,
            HookReturnCode = 18, ReferenceCount = 19, XChainClaimID = 20,
            XChainAccountCreateCount = 21, XChainAccountClaimCount = 22, AssetPrice = 23,
            MaximumAmount = 24, OutstandingAmount = 25, MPTAmount = 26, IssuerNode = 27,
            SubjectNode = 28, LastTxnTime = 95, Time = 96, TouchCount = 97, AccountIndex = 98,
            AccountCount = 99, RewardAccumulator = 100,
        }
        4 => { EmailHash = 1 }
        17 => {
            TakerPaysCurrency = 1, TakerPaysIssuer = 2, TakerGetsCurrency = 3, TakerGetsIssuer = 4,
        }
        21 => { MPTokenIssuanceID = 1 }
        5 => {
            LedgerHash = 1, ParentHash = 2, TransactionHash = 3, AccountHash = 4,
            PreviousTxnID = 5, LedgerIndex = 6, WalletLocator = 7, RootIndex = 8,
            AccountTxnID = 9, NFTokenID = 10, EmitParentTxnID = 11, EmitNonce = 12,
            EmitHookHash = 13, ObjectID = 14, AMMID = 15, BookDirectory = 16, InvoiceID = 17,
            Nickname = 18, Amendment = 19, HookOn = 20, Digest = 21, Channel = 22,
            ConsensusHash = 23, CheckID = 24, ValidatedHash = 25, PreviousPageMin = 26,
            NextPageMin = 27, NFTokenBuyOffer = 28, NFTokenSellOffer = 29, HookStateKey = 30,
            HookHash = 31, HookNamespace = 32, HookSetTxnID = 33, OfferID = 34, EscrowID = 35,
            URITokenID = 36, DomainID = 37, NextRandomDigest = 89, RandomData = 90,
            ManifestID = 91, HookOnOutgoing = 93, HookOnIncoming = 94, Cron = 95,
            HookCanEmit = 96, EmittedTxnID = 97, GovernanceMarks = 98, GovernanceFlags = 99,
        }
        9 => { Number = 1 }
        6 => {
            Amount = 1, Balance = 2, LimitAmount = 3, TakerPays = 4, TakerGets = 5, LowLimit = 6,
            HighLimit = 7, Fee = 8, SendMax = 9, DeliverMin = 10, Amount2 = 11, BidMin = 12,
            BidMax = 13, MinimumOffer = 16, RippleEscrow = 17, DeliveredAmount = 18,
            NFTokenBrokerFee = 19, HookCallbackFee = 20, LockedBalance = 21, BaseFeeDrops = 22,
            ReserveBaseDrops = 23, ReserveIncrementDrops = 24, LPTokenOut = 25, LPTokenIn = 26,
            EPrice = 27, Price = 28, SignatureReward = 29, MinAccountCreateAmount = 30,
            LPTokenBalance = 31, TrustLineRewardAccumulator = 99,
        }
        7 => {
            PublicKey = 1, MessageKey = 2, SigningPubKey = 3, TxnSignature = 4, URI = 5,
            Signature = 6, Domain = 7, FundCode = 8, RemoveCode = 9, ExpireCode = 10,
            CreateCode = 11, MemoType = 12, MemoData = 13, MemoFormat = 14, Fulfillment = 16,
            Condition = 17, MasterSignature = 18, UNLModifyValidator = 19,
            ValidatorToDisable = 20, ValidatorToReEnable = 21, HookStateData = 22,
            HookReturnString = 23, HookParameterName = 24, HookParameterValue = 25, Blob = 26,
            DIDDocument = 27, Data = 28, AssetClass = 29, Provider = 30, MPTokenMetadata = 31,
            CredentialType = 32, JsonTxDelta = 95, AppLoader = 96, HookName = 97,
            RemarkValue = 98, RemarkName = 99,
        }
        8 => {
            Account = 1, Owner = 2, Destination = 3, Issuer = 4, Authorize = 5, Unauthorize = 6,
            RegularKey = 8, NFTokenMinter = 9, EmitCallback = 10, Holder = 11, HookAccount = 16,
            OtherChainSource = 18, OtherChainDestination = 19, AttestationSignerAccount = 20,
            AttestationRewardAccount = 21, LockingChainDoor = 22, IssuingChainDoor = 23,
            Subject = 24, Inform = 99,
        }
        19 => {
            Indexes = 1, Hashes = 2, Amendments = 3, NFTokenOffers = 4, HookNamespaces = 5,
            CredentialIDs = 6, URITokenIDs = 99,
        }
        18 => { Paths = 1 }
        26 => { BaseAsset = 1, QuoteAsset = 2 }
        24 => {
            LockingChainIssue = 1, IssuingChainIssue = 2, Asset = 3, Asset2 = 4, ClaimCurrency = 5,
        }
        25 => { XChainBridge = 1 }
        14 => {
            TransactionMetaData = 2, CreatedNode = 3, DeletedNode = 4, ModifiedNode = 5,
            PreviousFields = 6, FinalFields = 7, NewFields = 8, TemplateEntry = 9, Memo = 10,
            SignerEntry = 11, NFToken = 12, EmitDetails = 13, Hook = 14, Signer = 16,
            Majority = 18, DisabledValidator = 19, EmittedTxn = 20, HookExecution = 21,
            HookParameter = 23, HookGrant = 24, VoteEntry = 25, AuctionSlot = 26,
            AuthAccount = 27, XChainClaimProofSig = 28, XChainCreateAccountProofSig = 29,
            XChainClaimAttestationCollectionElement = 30,
            XChainCreateAccountAttestationCollectionElement = 31, PriceData = 32,
            Credential = 33, RandomDigestEntry = 88, Manifest = 90, AmountEntry = 91,
            MintURIToken = 92, HookEmission = 93, ImportVLKey = 94, ActiveValidator = 95,
            GenesisMint = 96, Remark = 97, HighReward = 98, LowReward = 99,
        }
        15 => {
            Signers = 3, SignerEntries = 4, Template = 5, Necessary = 6, Sufficient = 7,
            AffectedNodes = 8, Memos = 9, NFTokens = 10, Hooks = 11, VoteSlots = 12,
            Majorities = 16, DisabledValidators = 17, HookExecutions = 18, HookParameters = 19,
            HookGrants = 20, XChainClaimAttestations = 21, XChainCreateAccountAttestations = 22,
            PriceDataSeries = 24, AuthAccounts = 25, AuthorizeCredentials = 26,
            UnauthorizeCredentials = 27, AcceptedCredentials = 28, RandomDigests = 91,
            Amounts = 92, HookEmissions = 93, ImportVLKeys = 94, ActiveValidators = 95,
            GenesisMints = 96, Remarks = 97,
        }
    }
}

/// Transaction types, as returned by [`crate::otxn::txn_type`].
pub mod tt {
    macro_rules! tt {
        ($($name:ident = $n:literal),* $(,)?) => { $(pub const $name: u32 = $n;)* };
    }

    tt! {
        PAYMENT = 0, ESCROW_CREATE = 1, ESCROW_FINISH = 2, ACCOUNT_SET = 3, ESCROW_CANCEL = 4,
        REGULAR_KEY_SET = 5, OFFER_CREATE = 7, OFFER_CANCEL = 8, TICKET_CREATE = 10,
        SIGNER_LIST_SET = 12, PAYCHAN_CREATE = 13, PAYCHAN_FUND = 14, PAYCHAN_CLAIM = 15,
        CHECK_CREATE = 16, CHECK_CASH = 17, CHECK_CANCEL = 18, DEPOSIT_PREAUTH = 19,
        TRUST_SET = 20, ACCOUNT_DELETE = 21, HOOK_SET = 22, NFTOKEN_MINT = 25,
        NFTOKEN_BURN = 26, NFTOKEN_CREATE_OFFER = 27, NFTOKEN_CANCEL_OFFER = 28,
        NFTOKEN_ACCEPT_OFFER = 29, CLAWBACK = 30, AMM_CLAWBACK = 31, AMM_CREATE = 35,
        AMM_DEPOSIT = 36, AMM_WITHDRAW = 37, AMM_VOTE = 38, AMM_BID = 39, AMM_DELETE = 40,
        URITOKEN_MINT = 45, URITOKEN_BURN = 46, URITOKEN_BUY = 47,
        URITOKEN_CREATE_SELL_OFFER = 48, URITOKEN_CANCEL_SELL_OFFER = 49,
        XCHAIN_CREATE_CLAIM_ID = 50, XCHAIN_COMMIT = 51, XCHAIN_CLAIM = 52,
        XCHAIN_ACCOUNT_CREATE_COMMIT = 53, XCHAIN_ADD_CLAIM_ATTESTATION = 54,
        XCHAIN_ADD_ACCOUNT_CREATE_ATTESTATION = 55, XCHAIN_MODIFY_BRIDGE = 56,
        XCHAIN_CREATE_BRIDGE = 57, DID_SET = 58, DID_DELETE = 59, ORACLE_SET = 60,
        ORACLE_DELETE = 61, LEDGER_STATE_FIX = 62, MPTOKEN_ISSUANCE_CREATE = 63,
        MPTOKEN_ISSUANCE_DESTROY = 64, MPTOKEN_ISSUANCE_SET = 65, MPTOKEN_AUTHORIZE = 66,
        CREDENTIAL_CREATE = 67, CREDENTIAL_ACCEPT = 68, CREDENTIAL_DELETE = 69,
        NFTOKEN_MODIFY = 70, PERMISSIONED_DOMAIN_SET = 71, PERMISSIONED_DOMAIN_DELETE = 72,
        ENTROPY = 89, MANIFEST_SET = 91, CRON = 92, CRON_SET = 93, REMARKS_SET = 94, REMIT = 95,
        GENESIS_MINT = 96, IMPORT = 97, CLAIM_REWARD = 98, INVOKE = 99, AMENDMENT = 100,
        FEE = 101, UNL_MODIFY = 102, EMIT_FAILURE = 103, UNL_REPORT = 104,
    }
}

/// Keylet type numbers for [`crate::util::keylet_raw`].
pub mod keylet {
    pub const HOOK: u32 = 1;
    pub const HOOK_STATE: u32 = 2;
    pub const ACCOUNT: u32 = 3;
    pub const AMENDMENTS: u32 = 4;
    pub const CHILD: u32 = 5;
    pub const SKIP: u32 = 6;
    pub const FEES: u32 = 7;
    pub const NEGATIVE_UNL: u32 = 8;
    pub const LINE: u32 = 9;
    pub const OFFER: u32 = 10;
    pub const QUALITY: u32 = 11;
    pub const EMITTED_DIR: u32 = 12;
    pub const TICKET: u32 = 13;
    pub const SIGNERS: u32 = 14;
    pub const CHECK: u32 = 15;
    pub const DEPOSIT_PREAUTH: u32 = 16;
    pub const UNCHECKED: u32 = 17;
    pub const OWNER_DIR: u32 = 18;
    pub const PAGE: u32 = 19;
    pub const ESCROW: u32 = 20;
    pub const PAYCHAN: u32 = 21;
    pub const EMITTED: u32 = 22;
    pub const NFT_OFFER: u32 = 23;
    pub const HOOK_DEFINITION: u32 = 24;
    pub const HOOK_STATE_DIR: u32 = 25;
    pub const CRON: u32 = 26;
    pub const MANIFEST: u32 = 37;
}
