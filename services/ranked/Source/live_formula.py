"""RL1 pure rating calculation. No IO. Approved performance-v1 formula."""
import math

TEAM_SIZES = {'ranked': 4, 'ranked_5v5': 5, 'ranked_6v6': 6, 'ranked_7v7': 7, 'ranked_8v8': 8}

POLICY = {'version':'shadowrun-performance-v1','initial_rating':1500,'k':32,
          'weights':{'contribution_bonus':0.5,'kills':0.3,'resurrects':0.2},
          'max_personal_points':4,'max_personal_fraction':0.25}

def require(ok,why):
    if not ok:raise ValueError(why)

def number(x):return type(x) in (int,float) and math.isfinite(x)

def calculate(match,ratings):
    require(match.get('live_ranked') is True,'Only explicitly labelled live inputs accepted')
    mode=match.get('rating_mode')
    require(mode in (None,'team_result_only_disconnect','retained_stats_disconnect_v1','early_rejoin_stats_v1','midround_rejoin_stats_v1','match_rejoin_stats_v1','match_result_only_rejoin'),'Unsupported rating mode')
    outcome_only=mode in ('team_result_only_disconnect','match_result_only_rejoin')
    players=match['players'];score=match['score']
    require(isinstance(players,list) and len(players) in (8,10,12,14,16),'Expected a supported ranked roster')
    require(isinstance(score,list) and len(score)==2 and all(type(n) is int and n>=0 for n in score)
            and score[0]!=score[1],'Expected a decisive match result')
    require(len({p['id'] for p in players})==len(players),'Duplicate player identity')
    require(all(type(p['team']) is int and p['team'] in (0,1) for p in players),'Invalid team')
    teams=[[p for p in players if p['team']==t] for t in (0,1)]
    require(len(teams[0])==len(teams[1]),'Teams must be equally sized')
    for p in players:
        require(p['id'] in ratings and number(ratings[p['id']]) and 0<=ratings[p['id']]<=10000,'Missing/invalid starting rating')
        if outcome_only:
            require(p.get('stats') is None,'Outcome-only ratings cannot use partial player statistics')
    averages=[sum(ratings[p['id']] for p in team)/len(team) for team in teams]
    expected=1/(1+10**((averages[1]-averages[0])/400))
    winner=0 if score[0]>score[1] else 1
    first=POLICY['k']*((1 if winner==0 else 0)-expected)
    bases=[first,-first];rows=[]
    # One player per team provides no teammate comparison. Small tests must not
    # imply that performance normalization has been validated for real 4v4 play.
    use_personal=len(players) in (8,10,12,14,16)
    for team_index,team in enumerate(teams):
        metrics={p['id']:{} for p in team};missing=[]
        for p in ([] if outcome_only else team):
            summary=(p.get('stats') or {}).get('stat_summary',{})
            end=(p.get('stats') or {}).get('round_end',{})
            for field in ('kills','resurrects'):
                v=summary.get(field)
                if type(v) is not int or v<0:missing.append(field)
                else:metrics[p['id']][field]=v
            bonus=summary.get('bonus_total');round_bonus=end.get('round_end_total')
            if type(bonus) is not int or type(round_bonus) is not int:missing.append('contribution_bonus')
            else:metrics[p['id']]['contribution_bonus']=bonus-round_bonus
        factors={p['id']:0.0 for p in team}
        enabled=use_personal and not missing and not outcome_only
        if enabled:
            for key,weight in POLICY['weights'].items():
                mean=sum(metrics[p['id']][key] for p in team)/len(team)
                deviations={p['id']:metrics[p['id']][key]-mean for p in team}
                scale=max(1,max(abs(x) for x in deviations.values()))
                for identity,deviation in deviations.items():factors[identity]+=weight*deviation/scale
        cap=min(POLICY['max_personal_points'],abs(bases[team_index])*POLICY['max_personal_fraction'])
        for p in team:
            personal=cap*factors[p['id']]
            delta=bases[team_index]+personal
            rows.append({'id':p['id'],'name':p.get('name',p['id']),'team':team_index,
                'rating_before':ratings[p['id']],'result_points':bases[team_index],
                'personal_points':personal,'delta':delta,'rating_after':ratings[p['id']]+delta,
                'performance_used':enabled,'performance_reason':('verified_disconnect_neutral_for_all_players' if outcome_only else 'draft_teammate_comparison' if enabled else
                    'one_player_per_team' if not use_personal else 'missing_or_invalid_stats_neutral_for_entire_team'),
                'missing_fields':sorted(set(missing)),'performance_inputs':metrics[p['id']]})
    require(abs(sum(r['delta'] for r in rows))<1e-8,'Preview conservation error')
    result={'policy':POLICY,'live_ranked':True,'rank_updates':True,'match_id':match['match_id'],
            'winner':winner,'team_average_before':averages,'rna_expected_win':expected,'players':rows}
    if mode is not None:result['rating_mode']=mode
    return result
