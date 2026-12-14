-module(wapi_routing_rules).

%% Terminals a routing ruleset may route to, read from the domain without a full varset.
%%
%% Only the party condition can be decided: the varset holds the party and the shop or
%% wallet. Any other condition is unknown and counts as allowed, so the result is every
%% terminal that some withdrawal of the party might be routed to.
%%
%% - entries and candidates are walked unless their predicate is false;
%% - delegates are walked until the first one whose predicate is true, as party
%%   management picks the first matching delegate; delegates with an unknown
%%   predicate are walked too;
%% - a ruleset already walked, including one referred to in a cycle, is skipped.

-include_lib("damsel/include/dmsl_domain_thrift.hrl").

-export([reachable_terminals/3]).

-type varset() :: #{
    party_ref := dmsl_domain_thrift:'PartyConfigRef'(),
    shop_id => dmsl_domain_thrift:'ShopID'(),
    wallet_id => dmsl_domain_thrift:'WalletID'()
}.

-type get_object() :: fun((ref()) -> {ok, term()} | {error, notfound}).
-type ref() ::
    {routing_rules, dmsl_domain_thrift:'RoutingRulesetRef'()}
    | {criterion, dmsl_domain_thrift:'CriterionRef'()}.

-type ruleset_ref() :: dmsl_domain_thrift:'RoutingRulesetRef'().
-type terminal_ref() :: dmsl_domain_thrift:'TerminalRef'().
-type predicate() :: dmsl_domain_thrift:'Predicate'().
-type ternary() :: boolean() | undefined.

-export_type([varset/0]).
-export_type([get_object/0]).

-record(acc, {
    visited = sets:new([{version, 2}]) :: sets:set(ruleset_ref()),
    terminals = [] :: [terminal_ref()]
}).

-spec reachable_terminals(ruleset_ref(), varset(), get_object()) -> [terminal_ref()].
reachable_terminals(RuleSetRef, VS, GetObject) ->
    #acc{terminals = Terminals} = walk_ruleset(RuleSetRef, VS, GetObject, #acc{}),
    lists:usort(Terminals).

walk_ruleset(RuleSetRef, VS, GetObject, #acc{visited = Visited} = Acc) ->
    case sets:is_element(RuleSetRef, Visited) of
        true ->
            Acc;
        false ->
            Acc1 = Acc#acc{visited = sets:add_element(RuleSetRef, Visited)},
            case GetObject({routing_rules, RuleSetRef}) of
                {ok, #domain_RoutingRuleset{} = RuleSet} ->
                    walk_ruleset_body(RuleSet, VS, GetObject, Acc1);
                _ ->
                    Acc1
            end
    end.

walk_ruleset_body(#domain_RoutingRuleset{entries = Entries}, VS, GetObject, Acc) when Entries =/= undefined ->
    lists:foldl(fun(Entry, AccIn) -> walk_entry(Entry, VS, GetObject, AccIn) end, Acc, Entries);
walk_ruleset_body(#domain_RoutingRuleset{decisions = {candidates, Candidates}}, VS, GetObject, Acc) ->
    lists:foldl(fun(Candidate, AccIn) -> walk_candidate(Candidate, VS, GetObject, AccIn) end, Acc, Candidates);
walk_ruleset_body(#domain_RoutingRuleset{decisions = {delegates, Delegates}}, VS, GetObject, Acc) ->
    walk_delegates(Delegates, VS, GetObject, Acc);
walk_ruleset_body(#domain_RoutingRuleset{decisions = undefined}, _VS, _GetObject, Acc) ->
    Acc.

walk_entry(#domain_RoutingEntry{allowed = Allowed, target = Target}, VS, GetObject, Acc) ->
    case test(Allowed, VS, GetObject) of
        false ->
            Acc;
        _ ->
            walk_target(Target, VS, GetObject, Acc)
    end.

walk_target({terminal, TerminalRef}, _VS, _GetObject, Acc) ->
    add_terminal(TerminalRef, Acc);
walk_target({ruleset, RuleSetRef}, VS, GetObject, Acc) ->
    walk_ruleset(RuleSetRef, VS, GetObject, Acc).

walk_candidate(#domain_RoutingCandidate{allowed = Allowed, terminal = TerminalRef}, VS, GetObject, Acc) ->
    case test(Allowed, VS, GetObject) of
        false ->
            Acc;
        _ ->
            add_terminal(TerminalRef, Acc)
    end.

walk_delegates([], _VS, _GetObject, Acc) ->
    Acc;
walk_delegates([#domain_RoutingDelegate{allowed = Allowed, ruleset = RuleSetRef} | Rest], VS, GetObject, Acc) ->
    case test(Allowed, VS, GetObject) of
        false ->
            walk_delegates(Rest, VS, GetObject, Acc);
        true ->
            walk_ruleset(RuleSetRef, VS, GetObject, Acc);
        undefined ->
            walk_delegates(Rest, VS, GetObject, walk_ruleset(RuleSetRef, VS, GetObject, Acc))
    end.

add_terminal(TerminalRef, #acc{terminals = Terminals} = Acc) ->
    Acc#acc{terminals = [TerminalRef | Terminals]}.

%% Same three-valued logic as party management's selector reduction.
-spec test(predicate(), varset(), get_object()) -> ternary().
test({constant, Value}, _VS, _GetObject) ->
    Value;
test({condition, Condition}, VS, _GetObject) ->
    test_condition(Condition, VS);
test({is_not, Predicate}, VS, GetObject) ->
    case test(Predicate, VS, GetObject) of
        undefined -> undefined;
        Value -> not Value
    end;
test({all_of, Predicates}, VS, GetObject) ->
    test_all(Predicates, VS, GetObject, true);
test({any_of, Predicates}, VS, GetObject) ->
    test_any(Predicates, VS, GetObject, false);
test({criterion, CriterionRef}, VS, GetObject) ->
    case GetObject({criterion, CriterionRef}) of
        {ok, #domain_Criterion{predicate = Predicate}} ->
            test(Predicate, VS, GetObject);
        _ ->
            undefined
    end.

test_all([], _VS, _GetObject, Result) ->
    Result;
test_all([Predicate | Rest], VS, GetObject, Result) ->
    case test(Predicate, VS, GetObject) of
        false -> false;
        true -> test_all(Rest, VS, GetObject, Result);
        undefined -> test_all(Rest, VS, GetObject, undefined)
    end.

test_any([], _VS, _GetObject, Result) ->
    Result;
test_any([Predicate | Rest], VS, GetObject, Result) ->
    case test(Predicate, VS, GetObject) of
        true -> true;
        false -> test_any(Rest, VS, GetObject, Result);
        undefined -> test_any(Rest, VS, GetObject, undefined)
    end.

test_condition(
    {party, #domain_PartyCondition{party_ref = PartyRef, definition = Definition}}, #{party_ref := PartyRef} = VS
) ->
    test_party_definition(Definition, VS);
test_condition({party, #domain_PartyCondition{}}, _VS) ->
    false;
test_condition(_Condition, _VS) ->
    undefined.

test_party_definition(undefined, _VS) ->
    true;
test_party_definition({shop_is, ShopID}, #{shop_id := VSShopID}) ->
    ShopID =:= VSShopID;
test_party_definition({wallet_is, WalletID}, #{wallet_id := VSWalletID}) ->
    WalletID =:= VSWalletID;
test_party_definition(_Definition, _VS) ->
    undefined.

%%

-ifdef(TEST).

-include_lib("eunit/include/eunit.hrl").

-spec test() -> _.

-define(PARTY(ID), #domain_PartyConfigRef{id = ID}).
-define(RS(ID), #domain_RoutingRulesetRef{id = ID}).
-define(TRM(ID), #domain_TerminalRef{id = ID}).
-define(CRIT(ID), #domain_CriterionRef{id = ID}).
-define(TRUE, {constant, true}).
-define(FALSE, {constant, false}).
-define(UNKNOWN, {condition, {currency_is, #domain_CurrencyRef{symbolic_code = <<"RUB">>}}}).
-define(SHOP_IS(Party, Shop),
    {condition, {party, #domain_PartyCondition{party_ref = ?PARTY(Party), definition = {shop_is, Shop}}}}
).

-define(WALLET_IS(Party, Wallet),
    {condition, {party, #domain_PartyCondition{party_ref = ?PARTY(Party), definition = {wallet_is, Wallet}}}}
).

-define(VS, #{party_ref => ?PARTY(<<"party">>), shop_id => <<"shop">>}).

entries(ID, Entries) ->
    {{routing_rules, ?RS(ID)}, #domain_RoutingRuleset{name = <<"rs">>, entries = Entries}}.

candidates(ID, Candidates) ->
    {{routing_rules, ?RS(ID)}, #domain_RoutingRuleset{name = <<"rs">>, decisions = {candidates, Candidates}}}.

delegates(ID, Delegates) ->
    {{routing_rules, ?RS(ID)}, #domain_RoutingRuleset{name = <<"rs">>, decisions = {delegates, Delegates}}}.

entry(Allowed, Target) ->
    #domain_RoutingEntry{allowed = Allowed, target = Target}.

candidate(Allowed, TerminalID) ->
    #domain_RoutingCandidate{allowed = Allowed, terminal = ?TRM(TerminalID)}.

delegate(Allowed, RuleSetID) ->
    #domain_RoutingDelegate{allowed = Allowed, ruleset = ?RS(RuleSetID)}.

terminals(Objects) ->
    terminals(Objects, ?VS).

terminals(Objects, VS) ->
    Domain = maps:from_list(Objects),
    GetObject = fun(Ref) ->
        case maps:find(Ref, Domain) of
            {ok, Object} -> {ok, Object};
            error -> {error, notfound}
        end
    end,
    [ID || #domain_TerminalRef{id = ID} <- reachable_terminals(?RS(1), VS, GetObject)].

-spec candidates_test() -> _.
candidates_test() ->
    ?assertEqual(
        [1, 3, 4],
        terminals([
            candidates(1, [candidate(?TRUE, 1), candidate(?FALSE, 2), candidate(?UNKNOWN, 3), candidate(?TRUE, 4)])
        ])
    ).

-spec nested_entries_test() -> _.
nested_entries_test() ->
    ?assertEqual(
        [1, 2, 3],
        terminals([
            entries(1, [
                entry(?TRUE, {terminal, ?TRM(1)}),
                entry(?UNKNOWN, {ruleset, ?RS(2)}),
                entry(?FALSE, {ruleset, ?RS(3)})
            ]),
            entries(2, [entry(?TRUE, {terminal, ?TRM(2)}), entry(?TRUE, {ruleset, ?RS(4)})]),
            entries(3, [entry(?TRUE, {terminal, ?TRM(5)})]),
            candidates(4, [candidate(?TRUE, 3)])
        ])
    ).

-spec delegates_stop_at_first_true_test() -> _.
delegates_stop_at_first_true_test() ->
    ?assertEqual(
        [2, 3],
        terminals([
            delegates(1, [delegate(?FALSE, 2), delegate(?UNKNOWN, 3), delegate(?TRUE, 4), delegate(?TRUE, 5)]),
            candidates(2, [candidate(?TRUE, 1)]),
            candidates(3, [candidate(?TRUE, 2)]),
            entries(4, [entry(?TRUE, {terminal, ?TRM(3)})]),
            candidates(5, [candidate(?TRUE, 4)])
        ])
    ).

-spec party_condition_test() -> _.
party_condition_test() ->
    Objects = [
        entries(1, [
            entry(?SHOP_IS(<<"party">>, <<"shop">>), {terminal, ?TRM(1)}),
            entry(?SHOP_IS(<<"party">>, <<"other">>), {terminal, ?TRM(2)}),
            entry(?SHOP_IS(<<"other">>, <<"shop">>), {terminal, ?TRM(3)}),
            entry(
                {condition, {party, #domain_PartyCondition{party_ref = ?PARTY(<<"party">>)}}},
                {terminal, ?TRM(4)}
            ),
            entry(?WALLET_IS(<<"party">>, <<"w">>), {terminal, ?TRM(5)})
        ])
    ],
    ?assertEqual([1, 4, 5], terminals(Objects)),
    %% A shop condition can't be decided for a wallet
    ?assertEqual([1, 2, 4], terminals(Objects, #{party_ref => ?PARTY(<<"party">>), wallet_id => <<"other">>})).

-spec combinations_test() -> _.
combinations_test() ->
    Mine = ?SHOP_IS(<<"party">>, <<"shop">>),
    Other = ?SHOP_IS(<<"party">>, <<"other">>),
    ?assertEqual(
        [1, 3, 4, 6],
        terminals([
            entries(1, [
                entry({all_of, [Mine, ?UNKNOWN]}, {terminal, ?TRM(1)}),
                entry({all_of, [Other, ?UNKNOWN]}, {terminal, ?TRM(2)}),
                entry({any_of, [Other, ?UNKNOWN]}, {terminal, ?TRM(3)}),
                entry({is_not, Other}, {terminal, ?TRM(4)}),
                entry({is_not, Mine}, {terminal, ?TRM(5)}),
                entry({is_not, ?UNKNOWN}, {terminal, ?TRM(6)}),
                entry({any_of, []}, {terminal, ?TRM(7)})
            ])
        ])
    ).

-spec criterion_test() -> _.
criterion_test() ->
    ?assertEqual(
        [1, 3],
        terminals([
            entries(1, [
                entry({criterion, ?CRIT(1)}, {terminal, ?TRM(1)}),
                entry({criterion, ?CRIT(2)}, {terminal, ?TRM(2)}),
                entry({criterion, ?CRIT(3)}, {terminal, ?TRM(3)})
            ]),
            {{criterion, ?CRIT(1)}, #domain_Criterion{name = <<"c">>, predicate = ?SHOP_IS(<<"party">>, <<"shop">>)}},
            {{criterion, ?CRIT(2)}, #domain_Criterion{name = <<"c">>, predicate = ?FALSE}}
        ])
    ).

-spec missing_and_cyclic_rulesets_test() -> _.
missing_and_cyclic_rulesets_test() ->
    ?assertEqual(
        [1, 2],
        terminals([
            entries(1, [
                entry(?TRUE, {terminal, ?TRM(1)}),
                entry(?TRUE, {ruleset, ?RS(2)}),
                entry(?TRUE, {ruleset, ?RS(404)})
            ]),
            entries(2, [entry(?TRUE, {terminal, ?TRM(2)}), entry(?TRUE, {ruleset, ?RS(1)})])
        ])
    ),
    ?assertEqual([], terminals([])).

-endif.
