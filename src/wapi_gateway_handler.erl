-module(wapi_gateway_handler).

-include_lib("fistful_proto/include/fistful_fistful_base_thrift.hrl").
-include_lib("fistful_proto/include/fistful_fistful_thrift.hrl").
-include_lib("fistful_proto/include/fistful_destination_thrift.hrl").
-include_lib("fistful_proto/include/fistful_wgw_thrift.hrl").
-include_lib("fistful_proto/include/fistful_wthd_thrift.hrl").

-export([handle_function/4]).

%% Schema version for internal path
-define(BENDER_SCHEMA_VER2, 2).

-spec handle_function(woody:func(), woody:args(), woody_context:ctx(), map()) ->
    {ok, term()} | no_return().
handle_function('CreateDestination', {Params}, WoodyCtx, _Opts) ->
    Hash = wapi_backend_utils:create_params_hash(Params),
    PartyID = Params#wgw_DestinationParams.party_id,
    ExternalID = Params#wgw_DestinationParams.external_id,
    Metadata = Params#wgw_DestinationParams.metadata,
    maybe
        {ok, ID} ?= gen_id(destination, PartyID, ExternalID, Hash, WoodyCtx),
        MarshaledParams = #destination_DestinationParams{
            id = ID,
            party_id = Params#wgw_DestinationParams.party_id,
            realm = Params#wgw_DestinationParams.realm,
            name = Params#wgw_DestinationParams.name,
            currency = Params#wgw_DestinationParams.currency,
            resource = Params#wgw_DestinationParams.resource,
            external_id = Params#wgw_DestinationParams.external_id,
            auth_data = Params#wgw_DestinationParams.auth_data
        },
        MarshaledContext = genlib:define(Metadata, wapi_codec:marshal(context, #{<<"wapi">> => #{}})),
        Args = {MarshaledParams, MarshaledContext},
        {ok, _} ?= wapi_woody_client:call_service(fistful_destination, 'Create', Args, WoodyCtx)
    else
        {error, {external_id_conflict, ConflictedID}} ->
            erlang:throw(#wgw_ExternalIDConflict{id = ConflictedID, external_id = ExternalID});
        {exception, Exception} ->
            erlang:throw(Exception)
    end;
handle_function('GetDestination', {DestinationID}, WoodyCtx, _Opts) ->
    Args = {DestinationID, #'fistful_base_EventRange'{}},
    maybe
        {ok, _} ?= wapi_woody_client:call_service(fistful_destination, 'Get', Args, WoodyCtx)
    else
        {exception, Exception} ->
            erlang:throw(Exception)
    end;
handle_function('GetDestinationByExternalID', {PartyID, ExternalID}, WoodyCtx, Opts) ->
    IdempotentKey = wapi_backend_utils:get_idempotent_key(destination, PartyID, ExternalID),
    case bender_client:get_internal_id(IdempotentKey, WoodyCtx) of
        {ok, DestinationID, _CtxData} ->
            handle_function('GetDestination', {DestinationID}, WoodyCtx, Opts);
        {error, internal_id_not_found} ->
            erlang:throw(#fistful_DestinationNotFound{})
    end;
handle_function('CreateWithdrawal', {Params}, WoodyCtx, _Opts) ->
    Hash = wapi_backend_utils:create_params_hash(Params),
    PartyID = Params#wgw_WithdrawalParams.party_id,
    ExternalID = Params#wgw_WithdrawalParams.external_id,
    Metadata = Params#wgw_WithdrawalParams.metadata,
    maybe
        {ok, ID} ?= gen_id(withdrawal, PartyID, ExternalID, Hash, WoodyCtx),
        MarshaledContext = genlib:define(Metadata, wapi_codec:marshal(context, #{<<"wapi">> => #{}})),
        MarshaledParams = #wthd_WithdrawalParams{
            id = ID,
            party_id = PartyID,
            wallet_id = Params#wgw_WithdrawalParams.wallet_id,
            destination_id = Params#wgw_WithdrawalParams.destination_id,
            body = Params#wgw_WithdrawalParams.body,
            external_id = ExternalID,
            metadata = Metadata,
            contact_info = Params#wgw_WithdrawalParams.contact_info,
            client_info = Params#wgw_WithdrawalParams.client_info,
            client_identity = Params#wgw_WithdrawalParams.client_identity
        },
        Args = {MarshaledParams, MarshaledContext},
        {ok, _} ?= wapi_woody_client:call_service(fistful_withdrawal, 'Create', Args, WoodyCtx)
    else
        {error, {external_id_conflict, ConflictedID}} ->
            erlang:throw(#wgw_ExternalIDConflict{id = ConflictedID, external_id = ExternalID});
        {exception, Exception} ->
            erlang:throw(Exception)
    end;
handle_function('GetWithdrawal', {WithdrawalID}, WoodyCtx, _Opts) ->
    Args = {WithdrawalID, #'fistful_base_EventRange'{}},
    maybe
        {ok, _} ?= wapi_woody_client:call_service(fistful_withdrawal, 'Get', Args, WoodyCtx)
    else
        {exception, Exception} ->
            erlang:throw(Exception)
    end;
handle_function('GetWithdrawalByExternalID', {PartyID, ExternalID}, WoodyCtx, Opts) ->
    IdempotentKey = wapi_backend_utils:get_idempotent_key(withdrawal, PartyID, ExternalID),
    case bender_client:get_internal_id(IdempotentKey, WoodyCtx) of
        {ok, WithdrawalID, _CtxData} ->
            handle_function('GetWithdrawal', {WithdrawalID}, WoodyCtx, Opts);
        {ok, WithdrawalID} ->
            handle_function('GetWithdrawal', {WithdrawalID}, WoodyCtx, Opts);
        {error, internal_id_not_found} ->
            erlang:throw(#fistful_WithdrawalNotFound{})
    end.

%%%

gen_id(Type, PartyID, ExternalID, Hash, WoodyCtx) ->
    IdempotentKey = wapi_backend_utils:get_idempotent_key(Type, PartyID, ExternalID),
    wapi_backend_utils:gen_sequence_id(Type, IdempotentKey, Hash, WoodyCtx, ?BENDER_SCHEMA_VER2).
