-module(wapi_gateway_tests_SUITE).

-include_lib("stdlib/include/assert.hrl").
-include_lib("common_test/include/ct.hrl").

-include_lib("wapi_wallet_dummy_data.hrl").
-include_lib("wapi_bouncer_data.hrl").

-include_lib("fistful_proto/include/fistful_fistful_base_thrift.hrl").
-include_lib("fistful_proto/include/fistful_fistful_thrift.hrl").
-include_lib("fistful_proto/include/fistful_account_thrift.hrl").
-include_lib("fistful_proto/include/fistful_destination_thrift.hrl").
-include_lib("fistful_proto/include/fistful_wthd_thrift.hrl").
-include_lib("fistful_proto/include/fistful_wthd_status_thrift.hrl").
-include_lib("fistful_proto/include/fistful_cashflow_thrift.hrl").
-include_lib("tds_proto/include/tds_storage_thrift.hrl").
-include_lib("fistful_proto/include/fistful_wgw_thrift.hrl").
-include_lib("bender_proto/include/bender_bender_thrift.hrl").

-export([all/0]).
-export([groups/0]).
-export([init_per_suite/1]).
-export([init_per_group/2]).
-export([end_per_group/2]).
-export([end_per_suite/1]).
-export([init_per_testcase/2]).
-export([end_per_testcase/2]).

-export([destination_thrift_create_rest_get_test/1]).
-export([destination_rest_create_thrift_get_test/1]).
-export([withdrawal_thrift_create_rest_get_test/1]).
-export([withdrawal_rest_create_thrift_get_test/1]).

-export([create_destination_ok_test/1]).
-export([create_destination_fail_external_id_conflict_test/1]).
-export([create_destination_fail_party_notfound_test/1]).
-export([get_destination_fail_notfound_test/1]).

-export([create_withdrawal_ok_test/1]).
-export([create_withdrawal_optional_absent_ok_test/1]).
-export([create_withdrawal_fail_external_id_conflict_test/1]).
-export([create_withdrawal_fail_backend_exception_test/1]).
-export([get_withdrawal_ok_test/1]).
-export([get_withdrawal_fail_notfound_test/1]).
-export([get_withdrawal_by_external_ok_test/1]).
-export([get_withdrawal_by_external_context_undefined_ok_test/1]).
-export([get_withdrawal_by_external_fail_bender_notfound_test/1]).
-export([get_withdrawal_by_external_fail_backend_notfound_test/1]).

-export([init/1]).

-type test_case_name() :: atom().
-type config() :: [{atom(), any()}].
-type group_name() :: atom().

-behaviour(supervisor).

-spec init([]) -> {ok, {supervisor:sup_flags(), [supervisor:child_spec()]}}.
init([]) ->
    {ok, {#{strategy => one_for_all, intensity => 1, period => 1}, []}}.

-spec all() -> [{group, test_case_name()}].
all() ->
    [
        {group, destination},
        {group, withdrawal}
    ].

-spec groups() -> [{group_name(), list(), [test_case_name()]}].
groups() ->
    [
        {destination, [], [
            destination_thrift_create_rest_get_test,
            destination_rest_create_thrift_get_test,
            create_destination_ok_test,
            create_destination_fail_external_id_conflict_test,
            create_destination_fail_party_notfound_test,
            get_destination_fail_notfound_test
        ]},
        {withdrawal, [], [
            withdrawal_thrift_create_rest_get_test,
            withdrawal_rest_create_thrift_get_test,
            create_withdrawal_ok_test,
            create_withdrawal_optional_absent_ok_test,
            create_withdrawal_fail_external_id_conflict_test,
            create_withdrawal_fail_backend_exception_test,
            get_withdrawal_ok_test,
            get_withdrawal_fail_notfound_test,
            get_withdrawal_by_external_ok_test,
            get_withdrawal_by_external_context_undefined_ok_test,
            get_withdrawal_by_external_fail_bender_notfound_test,
            get_withdrawal_by_external_fail_backend_notfound_test
        ]}
    ].
%

%%
%% starting/stopping
%%
-spec init_per_suite(config()) -> config().
init_per_suite(C) ->
    wapi_ct_helper:init_suite(?MODULE, C).

-spec end_per_suite(config()) -> _.
end_per_suite(C) ->
    _ = wapi_ct_helper:stop_mocked_service_sup(?config(suite_test_sup, C)),
    _ = [application:stop(App) || App <- ?config(apps, C)],
    ok.

-spec init_per_group(group_name(), config()) -> config().
init_per_group(_, Config) ->
    Party = genlib:bsuuid(),
    GroupSup = wapi_ct_helper:start_mocked_service_sup(?MODULE),
    _ = wapi_ct_helper_token_keeper:mock_api_key_token(Party, GroupSup),
    [{group_test_sup, GroupSup}, {context, wapi_ct_helper:get_context(?API_TOKEN)}, {party, Party} | Config].

-spec end_per_group(group_name(), config()) -> _.
end_per_group(_Group, C) ->
    _ = wapi_ct_helper:stop_mocked_service_sup(?config(group_test_sup, C)),
    ok.

-spec init_per_testcase(test_case_name(), config()) -> config().
init_per_testcase(Name, C) ->
    makeup_and_start_mock_per_testcase(Name, C).

-spec end_per_testcase(test_case_name(), config()) -> ok.
end_per_testcase(_Name, C) ->
    end_mock_per_testcase(C).

makeup_and_start_mock_per_testcase(Name, C) ->
    C1 = wapi_ct_helper:makeup_cfg([wapi_ct_helper:test_case_name(Name), wapi_ct_helper:woody_ctx()], C),
    TestSup = wapi_ct_helper:start_mocked_service_sup(?MODULE),
    {ok, _} = supervisor:start_child(TestSup, lechiffre_child_spec(C)),
    [{test_sup, TestSup} | C1].

end_mock_per_testcase(C) ->
    wapi_ct_helper:stop_mocked_service_sup(?config(test_sup, C)),
    ok.

lechiffre_child_spec(Config) ->
    LechiffreOpts = #{
        encryption_source => {json, {file, wapi_ct_helper:get_keysource("jwk.publ.json", Config)}},
        decryption_sources => [
            {json, {file, wapi_ct_helper:get_keysource("jwk.priv.json", Config)}}
        ]
    },
    lechiffre:child_spec(lechiffre, LechiffreOpts).

%%%

-spec destination_thrift_create_rest_get_test(config()) -> _.
destination_thrift_create_rest_get_test(C) ->
    PartyID = ?config(party, C),
    Params = generate_destination_params(PartyID, <<"Cross-transport destination">>, generate_resource(bank_card)),
    ID = uniq(),
    _ = mock_cross_transport(destination, ID, C),
    {ok, #destination_DestinationState{id = ID}} = create_destination_call(Params),
    _ = wapi_ct_helper_bouncer:mock_assert_destination_op_ctx(<<"GetDestination">>, ID, PartyID, C),
    {ok, Result} = call_api(
        fun swag_client_wallet_withdrawals_api:get_destination/3,
        #{binding => #{<<"destinationID">> => ID}},
        ?config(context, C)
    ),
    {bank_card, #fistful_base_ResourceBankCard{bank_card = Card}} = Params#wgw_DestinationParams.resource,
    ?assertMatch(
        #{
            <<"id">> := ID,
            <<"party">> := PartyID,
            <<"name">> := <<"Cross-transport destination">>,
            <<"realm">> := <<"Test">>,
            <<"currency">> := <<"RUB">>,
            <<"externalID">> := ?STRING,
            <<"isBlocked">> := false,
            <<"createdAt">> := ?TIMESTAMP,
            <<"metadata">> := #{<<"key">> := <<"val">>}
        },
        Result
    ),
    ?assertEqual(
        #{
            <<"type">> => <<"BankCardDestinationResource">>,
            <<"token">> => Card#fistful_base_BankCard.token,
            <<"bin">> => <<"424242">>,
            <<"lastDigits">> => <<"4242">>
        },
        maps:get(<<"resource">>, Result)
    ).

-spec destination_rest_create_thrift_get_test(config()) -> _.
destination_rest_create_thrift_get_test(C) ->
    PartyID = ?config(party, C),
    ID = uniq(),
    Resource = generate_resource(bank_card),
    {bank_card, #fistful_base_ResourceBankCard{bank_card = Card}} = Resource,
    Metadata = #{<<"order">> => <<"destination-order">>, <<"attempt">> => 2},
    _ = mock_cross_transport(destination, ID, C),
    _ = wapi_ct_helper_bouncer:mock_assert_party_op_ctx(<<"CreateDestination">>, PartyID, C),
    {ok, #{<<"id">> := ID}} = call_api(
        fun swag_client_wallet_withdrawals_api:create_destination/3,
        #{
            body => #{
                <<"party">> => PartyID,
                <<"name">> => <<"REST destination">>,
                <<"realm">> => <<"Test">>,
                <<"currency">> => <<"RUB">>,
                <<"externalID">> => <<"destination-external-id">>,
                <<"metadata">> => Metadata,
                <<"resource">> => #{
                    <<"type">> => <<"BankCardDestinationResource">>,
                    <<"token">> => wapi_crypto:create_resource_token({bank_card, Card}, undefined)
                },
                <<"additionalAuthData">> => #{
                    <<"type">> => <<"SenderReceiverDestinationAuthData">>,
                    <<"senderToken">> => <<"sender">>,
                    <<"receiverToken">> => <<"receiver">>
                }
            }
        },
        ?config(context, C)
    ),
    {ok, Destination} = get_destination_call(ID),
    ?assertMatch(
        #destination_DestinationState{
            id = ID,
            party_id = PartyID,
            name = <<"REST destination">>,
            realm = test,
            account = #account_Account{
                party_id = PartyID,
                currency = #fistful_base_CurrencyRef{symbolic_code = <<"RUB">>},
                realm = test
            },
            resource = Resource,
            external_id = <<"destination-external-id">>,
            blocking = unblocked,
            created_at = ?TIMESTAMP,
            auth_data =
                {sender_receiver, #destination_SenderReceiverAuthData{
                    sender = <<"sender">>, receiver = <<"receiver">>
                }}
        },
        Destination
    ),
    ?assertEqual(
        #{<<"wapi">> => #{<<"metadata">> => Metadata}},
        wapi_codec:unmarshal(context, Destination#destination_DestinationState.context)
    ).

-spec withdrawal_thrift_create_rest_get_test(config()) -> _.
withdrawal_thrift_create_rest_get_test(C) ->
    PartyID = ?config(party, C),
    Metadata = #{<<"order">> => <<"withdrawal-order">>, <<"attempt">> => 2},
    Params0 = generate_withdrawal_params(PartyID),
    Params = Params0#wgw_WithdrawalParams{metadata = wapi_codec:marshal(context, Metadata)},
    ID = uniq(),
    _ = mock_cross_transport(withdrawal, ID, C),
    {ok, #wthd_WithdrawalState{id = ID}} = create_withdrawal_call(Params),
    _ = wapi_ct_helper_bouncer:mock_assert_withdrawal_op_ctx(<<"GetWithdrawal">>, ID, PartyID, C),
    {ok, Result} = call_api(
        fun swag_client_wallet_withdrawals_api:get_withdrawal/3,
        #{binding => #{<<"withdrawalID">> => ID}},
        ?config(context, C)
    ),
    ?assertMatch(
        #{
            <<"id">> := ID,
            <<"party">> := PartyID,
            <<"wallet">> := <<"wallet-id">>,
            <<"destination">> := <<"destination-id">>,
            <<"externalID">> := <<"withdrawal-external-id">>,
            <<"body">> := #{<<"amount">> := ?INTEGER, <<"currency">> := ?RUB},
            <<"status">> := <<"Pending">>,
            <<"createdAt">> := ?TIMESTAMP,
            <<"metadata">> := Metadata,
            <<"contactInfo">> := #{<<"email">> := ?VALID_EMAIL, <<"phoneNumber">> := <<"+79991234567">>}
        },
        Result
    ).

-spec withdrawal_rest_create_thrift_get_test(config()) -> _.
withdrawal_rest_create_thrift_get_test(C) ->
    PartyID = ?config(party, C),
    ID = uniq(),
    Metadata = #{<<"order">> => <<"rest-withdrawal-order">>, <<"attempt">> => 3},
    _ = mock_cross_transport(withdrawal, ID, C),
    _ = wapi_ct_helper_bouncer:mock_assert_generic_op_ctx(
        [{destination, ?STRING, PartyID}, {wallet, ?STRING, ?STRING}],
        ?CTX_WAPI(#ctx_v1_WalletAPIOperation{
            id = <<"CreateWithdrawal">>, destination = ?STRING, wallet = ?STRING
        }),
        C
    ),
    {ok, #{<<"id">> := ID}} = call_api(
        fun swag_client_wallet_withdrawals_api:create_withdrawal/3,
        #{
            body => #{
                <<"party">> => PartyID,
                <<"wallet">> => ?STRING,
                <<"destination">> => ?STRING,
                <<"body">> => #{<<"amount">> => ?INTEGER, <<"currency">> => ?RUB},
                <<"externalID">> => <<"rest-withdrawal-external-id">>,
                <<"metadata">> => Metadata,
                <<"contactInfo">> => #{<<"email">> => ?VALID_EMAIL, <<"phoneNumber">> => <<"+79991234567">>},
                <<"clientInfo">> => #{<<"ip">> => <<"192.0.2.1">>, <<"fingerprint">> => <<"rest-client">>}
            }
        },
        ?config(context, C)
    ),
    {ok, Withdrawal} = get_withdrawal_call(ID),
    ?assertMatch(
        #wthd_WithdrawalState{
            id = ID,
            party_id = PartyID,
            wallet_id = ?STRING,
            destination_id = ?STRING,
            body = ?CASH,
            external_id = <<"rest-withdrawal-external-id">>,
            status = {pending, #wthd_status_Pending{}},
            created_at = ?TIMESTAMP,
            contact_info = #fistful_base_ContactInfo{email = ?VALID_EMAIL, phone_number = <<"+79991234567">>},
            client_info = #fistful_base_ClientInfo{ip_address = <<"192.0.2.1">>, fingerprint = <<"rest-client">>}
        },
        Withdrawal
    ),
    ?assertEqual(Metadata, wapi_codec:unmarshal(context, Withdrawal#wthd_WithdrawalState.metadata)),
    ?assertEqual(
        #{<<"wapi">> => #{<<"metadata">> => Metadata}},
        wapi_codec:unmarshal(context, Withdrawal#wthd_WithdrawalState.context)
    ).

-spec call_api(function(), map(), wapi_client_lib:context()) -> {ok, term()} | {error, term()}.
call_api(F, Params, Context) ->
    {Url, PreparedParams, Opts} = wapi_client_lib:make_request(Context, Params),
    Response = F(Url, PreparedParams, Opts),
    wapi_client_lib:handle_response(Response).

mock_cross_transport(Type, ID, C) ->
    %% The testcase owns the table, not a short-lived Woody request process.
    Table = ets:new(?MODULE, [set, public]),
    {Service, NotFound, BuildState, ExtraServices} =
        case Type of
            destination ->
                {fistful_destination, #fistful_DestinationNotFound{}, fun destination_from_create/2, []};
            withdrawal ->
                PartyID = ?config(party, C),
                Destination = generate_destination(PartyID, generate_resource(bank_card), generate_context(PartyID)),
                {fistful_withdrawal, #fistful_WithdrawalNotFound{}, fun withdrawal_from_create/2, [
                    {fistful_destination, fun('Get', {?STRING, #fistful_base_EventRange{}}) ->
                        {ok, Destination}
                    end}
                ]}
        end,
    wapi_ct_helper:mock_services(
        [
            {bender, fun('GenerateID', _) -> {ok, #bender_GenerationResult{internal_id = ID}} end},
            {Service, fun
                ('Create', {Params, Context}) ->
                    State = BuildState(Params, Context),
                    ?assertEqual(ID, element(2, State)),
                    true = ets:insert_new(Table, {ID, State}),
                    {ok, State};
                ('Get', {GetID, #fistful_base_EventRange{}}) when GetID =:= ID ->
                    case ets:lookup(Table, GetID) of
                        [] -> {throwing, NotFound};
                        [{GetID, State}] -> {ok, State}
                    end
            end}
            | ExtraServices
        ],
        C
    ).

destination_from_create(Params, Context) ->
    #destination_DestinationState{
        id = Params#destination_DestinationParams.id,
        party_id = Params#destination_DestinationParams.party_id,
        realm = Params#destination_DestinationParams.realm,
        name = Params#destination_DestinationParams.name,
        resource = Params#destination_DestinationParams.resource,
        external_id = Params#destination_DestinationParams.external_id,
        auth_data = Params#destination_DestinationParams.auth_data,
        account = #account_Account{
            account_id = ?INTEGER,
            party_id = Params#destination_DestinationParams.party_id,
            realm = Params#destination_DestinationParams.realm,
            currency = #fistful_base_CurrencyRef{symbolic_code = Params#destination_DestinationParams.currency}
        },
        context = Context,
        blocking = unblocked,
        created_at = ?TIMESTAMP
    }.

withdrawal_from_create(Params, Context) ->
    #wthd_WithdrawalState{
        id = Params#wthd_WithdrawalParams.id,
        party_id = Params#wthd_WithdrawalParams.party_id,
        wallet_id = Params#wthd_WithdrawalParams.wallet_id,
        destination_id = Params#wthd_WithdrawalParams.destination_id,
        body = Params#wthd_WithdrawalParams.body,
        external_id = Params#wthd_WithdrawalParams.external_id,
        metadata = Params#wthd_WithdrawalParams.metadata,
        contact_info = Params#wthd_WithdrawalParams.contact_info,
        client_info = Params#wthd_WithdrawalParams.client_info,
        client_identity = Params#wthd_WithdrawalParams.client_identity,
        context = Context,
        domain_revision = 123,
        status = {pending, #wthd_status_Pending{}},
        created_at = ?TIMESTAMP,
        effective_final_cash_flow = #cashflow_FinalCashFlow{postings = []},
        sessions = [],
        adjustments = []
    }.

-spec create_destination_ok_test(config()) -> _.
create_destination_ok_test(C) ->
    PartyID = wapi_ct_helper:cfg(party, C),
    Resource = generate_resource(bank_card),
    Context = generate_context(PartyID),
    Destination = generate_destination(PartyID, Resource, Context),
    _ = wapi_ct_helper:mock_services(
        [
            {bender, fun
                ('GenerateID', _) -> {ok, ?GENERATE_ID_RESULT};
                ('GetInternalID', _) -> {ok, ?GET_INTERNAL_ID_RESULT}
            end},
            {fistful_destination, fun
                ('Create', _) -> {ok, Destination};
                ('GetContext', _) -> {ok, ?DEFAULT_CONTEXT(PartyID)};
                ('Get', _) -> {ok, Destination};
                ('GetDestinationByExternalID', _) -> {ok, Destination}
            end}
        ],
        C
    ),
    Name = Destination#destination_DestinationState.name,
    Params = generate_destination_params(PartyID, Name, Resource),
    {ok, #destination_DestinationState{id = DestinationID}} = create_destination_call(Params),
    {ok, #destination_DestinationState{id = DestinationID}} = get_destination_call(DestinationID),
    {ok, #destination_DestinationState{id = DestinationID}} = get_destination_by_external_call(PartyID, DestinationID).

-spec create_destination_fail_external_id_conflict_test(config()) -> _.
create_destination_fail_external_id_conflict_test(C) ->
    PartyID = wapi_ct_helper:cfg(party, C),
    Params = generate_destination_params(PartyID, uniq(), generate_resource(bank_card)),
    ExternalID = Params#wgw_DestinationParams.external_id,
    ConflictedID = uniq(),
    IdempotentKey = wapi_backend_utils:get_idempotent_key(destination, PartyID, ExternalID),
    _ = wapi_ct_helper:mock_services(
        [
            {bender, fun('GenerateID', {Key, _, Context}) when Key =:= IdempotentKey ->
                #{<<"params_hash">> := Hash} = BenderContext = bender_msgp_marshalling:unmarshal(Context),
                {ok, #bender_GenerationResult{
                    internal_id = ConflictedID,
                    context = bender_msgp_marshalling:marshal(BenderContext#{<<"params_hash">> => Hash + 1})
                }}
            end}
        ],
        C
    ),
    ?assertEqual(
        {exception, #wgw_ExternalIDConflict{id = ConflictedID, external_id = ExternalID}},
        create_destination_call(Params)
    ).

-spec create_destination_fail_party_notfound_test(config()) -> _.
create_destination_fail_party_notfound_test(C) ->
    PartyID = wapi_ct_helper:cfg(party, C),
    Params = generate_destination_params(PartyID, uniq(), generate_resource(bank_card)),
    _ = wapi_ct_helper:mock_services(
        [
            {bender, fun('GenerateID', _) -> {ok, ?GENERATE_ID_RESULT} end},
            {fistful_destination, fun('Create', _) -> {throwing, #fistful_PartyNotFound{}} end}
        ],
        C
    ),
    ?assertEqual(
        {exception, #fistful_PartyNotFound{}},
        create_destination_call(Params)
    ).

-spec get_destination_fail_notfound_test(config()) -> _.
get_destination_fail_notfound_test(C) ->
    DestinationID = uniq(),
    _ = wapi_ct_helper:mock_services(
        [
            {fistful_destination, fun('Get', {ID, #'fistful_base_EventRange'{}}) when ID =:= DestinationID ->
                {throwing, #fistful_DestinationNotFound{}}
            end}
        ],
        C
    ),
    ?assertEqual(
        {exception, #fistful_DestinationNotFound{}},
        get_destination_call(DestinationID)
    ).

%%%

-spec create_withdrawal_ok_test(config()) -> _.
create_withdrawal_ok_test(C) ->
    Params0 = generate_withdrawal_params(wapi_ct_helper:cfg(party, C)),
    Params = Params0#wgw_WithdrawalParams{
        metadata = #{
            <<"wapi">> =>
                {obj, #{
                    {str, <<"order_id">>} => {str, <<"order-123">>},
                    {str, <<"attempt">>} => {i, 2}
                }}
        }
    },
    Withdrawal = generate_withdrawal(Params),
    _ = mock_withdrawal_create(Params, Withdrawal, {ok, Withdrawal}, C),
    ?assertEqual({ok, Withdrawal}, create_withdrawal_call(Params)).

-spec create_withdrawal_optional_absent_ok_test(config()) -> _.
create_withdrawal_optional_absent_ok_test(C) ->
    Params = #wgw_WithdrawalParams{
        party_id = wapi_ct_helper:cfg(party, C),
        wallet_id = <<"wallet-id">>,
        destination_id = <<"destination-id">>,
        body = ?CASH
    },
    Withdrawal = generate_withdrawal(Params),
    _ = mock_withdrawal_create(Params, Withdrawal, {ok, Withdrawal}, C),
    ?assertEqual({ok, Withdrawal}, create_withdrawal_call(Params)).

-spec create_withdrawal_fail_external_id_conflict_test(config()) -> _.
create_withdrawal_fail_external_id_conflict_test(C) ->
    PartyID = wapi_ct_helper:cfg(party, C),
    Params = generate_withdrawal_params(PartyID),
    ExternalID = Params#wgw_WithdrawalParams.external_id,
    ConflictedID = <<"conflicted-withdrawal-id">>,
    IdempotentKey = wapi_backend_utils:get_idempotent_key(withdrawal, PartyID, ExternalID),
    _ = wapi_ct_helper:mock_services(
        [
            {bender, fun('GenerateID', {Key, Schema, Context}) ->
                ?assertEqual(IdempotentKey, Key),
                ?assertEqual({sequence, #bender_SequenceSchema{sequence_id = <<"withdrawal">>}}, Schema),
                #{<<"params_hash">> := Hash} = BenderContext = bender_msgp_marshalling:unmarshal(Context),
                ?assertEqual(wapi_backend_utils:create_params_hash(Params), Hash),
                {ok, #bender_GenerationResult{
                    internal_id = ConflictedID,
                    context = bender_msgp_marshalling:marshal(BenderContext#{<<"params_hash">> => Hash + 1})
                }}
            end}
        ],
        C
    ),
    ?assertEqual(
        {exception, #wgw_ExternalIDConflict{id = ConflictedID, external_id = ExternalID}},
        create_withdrawal_call(Params)
    ).

-spec create_withdrawal_fail_backend_exception_test(config()) -> _.
create_withdrawal_fail_backend_exception_test(C) ->
    Params = generate_withdrawal_params(wapi_ct_helper:cfg(party, C)),
    Exception = #wthd_InconsistentWithdrawalCurrency{
        withdrawal_currency = #fistful_base_CurrencyRef{symbolic_code = <<"RUB">>},
        destination_currency = #fistful_base_CurrencyRef{symbolic_code = <<"USD">>},
        wallet_currency = #fistful_base_CurrencyRef{symbolic_code = <<"EUR">>}
    },
    _ = mock_withdrawal_create(Params, generate_withdrawal(Params), {throwing, Exception}, C),
    ?assertEqual({exception, Exception}, create_withdrawal_call(Params)).

-spec get_withdrawal_ok_test(config()) -> _.
get_withdrawal_ok_test(C) ->
    Withdrawal = generate_withdrawal(generate_withdrawal_params(wapi_ct_helper:cfg(party, C))),
    ID = Withdrawal#wthd_WithdrawalState.id,
    _ = wapi_ct_helper:mock_services([withdrawal_get_mock(ID, {ok, Withdrawal})], C),
    ?assertEqual({ok, Withdrawal}, get_withdrawal_call(ID)).

-spec get_withdrawal_fail_notfound_test(config()) -> _.
get_withdrawal_fail_notfound_test(C) ->
    ID = <<"missing-withdrawal-id">>,
    Exception = #fistful_WithdrawalNotFound{},
    _ = wapi_ct_helper:mock_services([withdrawal_get_mock(ID, {throwing, Exception})], C),
    ?assertEqual({exception, Exception}, get_withdrawal_call(ID)).

-spec get_withdrawal_by_external_ok_test(config()) -> _.
get_withdrawal_by_external_ok_test(C) ->
    get_withdrawal_by_external_ok(#{<<"context_data">> => <<"saved-context">>}, C).

-spec get_withdrawal_by_external_context_undefined_ok_test(config()) -> _.
get_withdrawal_by_external_context_undefined_ok_test(C) ->
    get_withdrawal_by_external_ok(undefined, C).

-spec get_withdrawal_by_external_fail_bender_notfound_test(config()) -> _.
get_withdrawal_by_external_fail_bender_notfound_test(C) ->
    PartyID = wapi_ct_helper:cfg(party, C),
    ExternalID = <<"missing-external-id">>,
    _ = wapi_ct_helper:mock_services(
        [withdrawal_external_mock(PartyID, ExternalID, {throwing, #bender_InternalIDNotFound{}})],
        C
    ),
    ?assertEqual(
        {exception, #fistful_WithdrawalNotFound{}},
        get_withdrawal_by_external_call(PartyID, ExternalID)
    ).

-spec get_withdrawal_by_external_fail_backend_notfound_test(config()) -> _.
get_withdrawal_by_external_fail_backend_notfound_test(C) ->
    PartyID = wapi_ct_helper:cfg(party, C),
    ExternalID = <<"withdrawal-external-id">>,
    ID = <<"missing-withdrawal-id">>,
    Exception = #fistful_WithdrawalNotFound{},
    _ = wapi_ct_helper:mock_services(
        [
            withdrawal_external_mock(
                PartyID,
                ExternalID,
                {ok, #bender_GetInternalIDResult{
                    internal_id = ID,
                    context = bender_msgp_marshalling:marshal(#{})
                }}
            ),
            withdrawal_get_mock(ID, {throwing, Exception})
        ],
        C
    ),
    ?assertEqual({exception, Exception}, get_withdrawal_by_external_call(PartyID, ExternalID)).

get_withdrawal_by_external_ok(Context, C) ->
    PartyID = wapi_ct_helper:cfg(party, C),
    Params = generate_withdrawal_params(PartyID),
    Withdrawal = generate_withdrawal(Params),
    ID = Withdrawal#wthd_WithdrawalState.id,
    ExternalID = Params#wgw_WithdrawalParams.external_id,
    ?assertNotEqual(ID, ExternalID),
    _ = wapi_ct_helper:mock_services(
        [
            withdrawal_external_mock(
                PartyID,
                ExternalID,
                {ok, #bender_GetInternalIDResult{
                    internal_id = ID,
                    context = bender_msgp_marshalling:marshal(Context)
                }}
            ),
            withdrawal_get_mock(ID, {ok, Withdrawal})
        ],
        C
    ),
    ?assertEqual({ok, Withdrawal}, get_withdrawal_by_external_call(PartyID, ExternalID)).

mock_withdrawal_create(Params, Withdrawal, Result, C) ->
    ID = Withdrawal#wthd_WithdrawalState.id,
    PartyID = Params#wgw_WithdrawalParams.party_id,
    ExternalID = Params#wgw_WithdrawalParams.external_id,
    ExpectedParams = #wthd_WithdrawalParams{
        id = ID,
        party_id = PartyID,
        wallet_id = Params#wgw_WithdrawalParams.wallet_id,
        destination_id = Params#wgw_WithdrawalParams.destination_id,
        body = Params#wgw_WithdrawalParams.body,
        external_id = ExternalID,
        quote = undefined,
        metadata = Params#wgw_WithdrawalParams.metadata,
        contact_info = Params#wgw_WithdrawalParams.contact_info,
        client_info = Params#wgw_WithdrawalParams.client_info,
        client_identity = Params#wgw_WithdrawalParams.client_identity
    },
    ExpectedContext = genlib:define(
        Params#wgw_WithdrawalParams.metadata,
        wapi_codec:marshal(context, #{<<"wapi">> => #{}})
    ),
    wapi_ct_helper:mock_services(
        [
            {bender, fun('GenerateID', {Key, Schema, Context}) ->
                case ExternalID of
                    undefined ->
                        Prefix = wapi_backend_utils:get_idempotent_key(withdrawal, PartyID, <<>>),
                        ?assertEqual({0, byte_size(Prefix)}, binary:match(Key, Prefix)),
                        ?assert(byte_size(Key) > byte_size(Prefix));
                    _ ->
                        ?assertEqual(wapi_backend_utils:get_idempotent_key(withdrawal, PartyID, ExternalID), Key)
                end,
                ?assertEqual({sequence, #bender_SequenceSchema{sequence_id = <<"withdrawal">>}}, Schema),
                #{<<"params_hash">> := Hash} = bender_msgp_marshalling:unmarshal(Context),
                ?assertEqual(wapi_backend_utils:create_params_hash(Params), Hash),
                {ok, #bender_GenerationResult{internal_id = ID}}
            end},
            {fistful_withdrawal, fun('Create', {BackendParams, Context}) ->
                ?assertEqual(ExpectedParams, BackendParams),
                ?assertEqual(ExpectedContext, Context),
                Result
            end}
        ],
        C
    ).

withdrawal_get_mock(WithdrawalID, Result) ->
    {fistful_withdrawal, fun('Get', {ID, Range}) ->
        ?assertEqual(WithdrawalID, ID),
        ?assertEqual(#fistful_base_EventRange{}, Range),
        Result
    end}.

withdrawal_external_mock(PartyID, ExternalID, Result) ->
    IdempotentKey = wapi_backend_utils:get_idempotent_key(withdrawal, PartyID, ExternalID),
    {bender, fun('GetInternalID', {Key}) ->
        ?assertEqual(IdempotentKey, Key),
        Result
    end}.

generate_withdrawal_params(PartyID) ->
    #wgw_WithdrawalParams{
        party_id = PartyID,
        wallet_id = <<"wallet-id">>,
        destination_id = <<"destination-id">>,
        body = ?CASH,
        external_id = <<"withdrawal-external-id">>,
        metadata = #{},
        contact_info = #fistful_base_ContactInfo{
            phone_number = <<"+79991234567">>,
            email = ?VALID_EMAIL
        },
        client_info = #fistful_base_ClientInfo{
            ip_address = <<"192.0.2.1">>,
            fingerprint = <<"client-fingerprint">>
        },
        client_identity = #fistful_base_ClientIdentity{
            customer_id = <<"customer-id">>,
            user_id = <<"user-id">>
        }
    }.

generate_withdrawal(Params) ->
    #wthd_WithdrawalState{
        id = <<"withdrawal-internal-id">>,
        party_id = Params#wgw_WithdrawalParams.party_id,
        wallet_id = Params#wgw_WithdrawalParams.wallet_id,
        destination_id = Params#wgw_WithdrawalParams.destination_id,
        body = Params#wgw_WithdrawalParams.body,
        external_id = Params#wgw_WithdrawalParams.external_id,
        metadata = Params#wgw_WithdrawalParams.metadata,
        contact_info = Params#wgw_WithdrawalParams.contact_info,
        client_info = Params#wgw_WithdrawalParams.client_info,
        client_identity = Params#wgw_WithdrawalParams.client_identity,
        created_at = ?TIMESTAMP,
        domain_revision = 123,
        context = ?DEFAULT_CONTEXT(Params#wgw_WithdrawalParams.party_id),
        effective_final_cash_flow = #cashflow_FinalCashFlow{postings = []},
        sessions = [],
        adjustments = []
    }.

create_withdrawal_call(Params) ->
    call({{fistful_wgw_thrift, 'WalletGateway'}, 'CreateWithdrawal', {Params}}).

get_withdrawal_call(ID) ->
    call({{fistful_wgw_thrift, 'WalletGateway'}, 'GetWithdrawal', {ID}}).

get_withdrawal_by_external_call(PartyID, ExternalID) ->
    call({{fistful_wgw_thrift, 'WalletGateway'}, 'GetWithdrawalByExternalID', {PartyID, ExternalID}}).

get_destination_by_external_call(PartyID, DestinationID) ->
    Request = {{fistful_wgw_thrift, 'WalletGateway'}, 'GetDestinationByExternalID', {PartyID, DestinationID}},
    call(Request).

get_destination_call(DestinationID) ->
    Request = {{fistful_wgw_thrift, 'WalletGateway'}, 'GetDestination', {DestinationID}},
    call(Request).

create_destination_call(Params) ->
    Request = {{fistful_wgw_thrift, 'WalletGateway'}, 'CreateDestination', {Params}},
    call(Request).

generate_destination_params(PartyID, Name, Resource) ->
    #wgw_DestinationParams{
        party_id = PartyID,
        realm = test,
        name = Name,
        currency = <<"RUB">>,
        resource = Resource,
        external_id = ?STRING,
        metadata = generate_context(PartyID),
        auth_data =
            {sender_receiver, #destination_SenderReceiverAuthData{
                sender = <<"SenderToken">>,
                receiver = <<"ReceiverToken">>
            }}
    }.

generate_destination(PartyID, Resource, Context) ->
    #destination_DestinationState{
        id = ?STRING,
        name = uniq(),
        account = #account_Account{
            account_id = ?INTEGER,
            party_id = PartyID,
            currency = #'fistful_base_CurrencyRef'{
                symbolic_code = <<"RUB">>
            },
            realm = test
        },
        resource = Resource,
        external_id = ?STRING,
        created_at = <<"2016-03-22T06:12:27Z">>,
        blocking = unblocked,
        metadata = #{<<"key">> => {str, <<"val">>}},
        context = Context,
        party_id = PartyID,
        realm = test,
        auth_data =
            {sender_receiver, #destination_SenderReceiverAuthData{
                sender = <<"SenderToken">>,
                receiver = <<"ReceiverToken">>
            }}
    }.

generate_context(PartyID) ->
    #{
        ?CTX_NS =>
            {obj, #{
                {str, <<"owner">>} => {str, PartyID},
                {str, <<"name">>} => {str, uniq()},
                {str, <<"metadata">>} => {obj, #{{str, <<"key">>} => {str, <<"val">>}}}
            }}
    }.

generate_resource(bank_card) ->
    {bank_card, #'fistful_base_ResourceBankCard'{
        bank_card = #'fistful_base_BankCard'{
            token = uniq(),
            bin = <<"424242">>,
            masked_pan = <<"4242">>,
            bank_name = uniq(),
            payment_system = #'fistful_base_PaymentSystemRef'{id = <<"foo">>},
            issuer_country = rus,
            card_type = debit,
            exp_date = #'fistful_base_BankCardExpDate'{
                month = 12,
                year = 2200
            }
        }
    }}.

uniq() ->
    genlib:bsuuid().

call(Request) ->
    Opts = #{
        url => <<"http://[::1]:8022/v1/wallet_gateway">>,
        event_handler => {scoper_woody_event_handler, #{}}
    },
    Context = woody_context:new(),
    woody_client:call(Request, Opts, Context).
