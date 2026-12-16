-module(wapi_ct_helper_woody_wrapper).

-behaviour(woody_server_thrift_handler).

%% API
-export([handle_function/4]).

-export([child_spec/0]).

-type handler_opts() :: #{
    handler := module(),
    _ => _
}.

-define(DEFAULT_HANDLING_TIMEOUT, 30000).

-callback handle_function(woody:func(), woody:args(), handler_opts()) -> term() | no_return().

-spec handle_function(woody:func(), woody:args(), woody_context:ctx(), handler_opts()) ->
    {ok, term()} | no_return().
handle_function(Func, Args, WoodyContext, #{handler := Handler} = Opts) ->
    scoper:scope(
        wapi,
        fun() -> Handler:handle_function(Func, Args, WoodyContext, Opts) end
    ).

-spec child_spec() -> supervisor:child_spec().
child_spec() ->
    EventHandlerOpts = genlib_app:env(wapi, scoper_event_handler_options, #{}),
    DefaultTimeout = genlib_app:env(wapi, default_woody_handling_timeout, ?DEFAULT_HANDLING_TIMEOUT),
    WoodyOpts = maps:with([net_opts, handler_limits], genlib_app:env(wapi, woody_opts, #{})),
    {ok, IP} = inet:parse_address(genlib_app:env(wapi, gw_ip, "::1")),
    DefaultWrapperOpts = #{
        default_handling_timeout => DefaultTimeout
    },
    Options = WoodyOpts#{
        ip => IP,
        port => genlib_app:env(wapi, gw_port, 8022),
        event_handler => {scoper_woody_event_handler, EventHandlerOpts},
        handlers => [
            gw_handler(?MODULE, DefaultWrapperOpts)
        ]
    },
    woody_server:child_spec(wapi_thrift_gateway, Options).

%%%

gw_handler(Wrapper, Opts) ->
    Path = "/v1/wallet_gateway",
    Service = {fistful_wgw_thrift, 'WalletGateway'},
    {Path, {Service, {Wrapper, Opts#{handler => wapi_gateway_handler}}}}.
