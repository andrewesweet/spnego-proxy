#!/usr/bin/env python3
"""Run the breaker checks with TLA2TOOLS set to the jar and optional JAVA.

An argument is a regular expression for the names of the checks to run."""
import json
import os
import re
import shutil
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from tempfile import TemporaryDirectory

def literal(obj):
    if isinstance(obj,bool): return str(obj).upper()
    if isinstance(obj,list): return '{'+','.join(map(literal,obj))+'}'
    return json.dumps(obj)

cases={}
def case(name, menu='', route='', goal='TRUE', fault='none', mode='password',
         clients=2, horizon=0, short=False, n=2, live='', extra='TRUE', tries=0, pause=3,
         span='shared', fixed=False, safe=True):
    path=route.split()
    if short: span='none'
    constants=dict(N=n,C=2,L=2,Tries=tries,Pause=pause,Clients=clients,Horizon=horizon,Span=span,Fixed=fixed,
                   Mode=mode,Live=bool(live),Fault=fault,Menu=menu.split())
    plan='<<'+','.join(literal(s.split('|')) for s in path)+'>>'
    mod=f'''---- MODULE Run ----
EXTENDS Breaker
Route == {plan}
Miss == ~(x.pc={len(path)} /\\ ({goal}))
RunSpec == Init /\\ [][Next /\\ ({extra})]_vars
====
'''
    config='SPECIFICATION RunSpec\nCONSTANTS\n'+'\n'.join(f' {k} = {literal(v)}' for k,v in constants.items())+'\n Plan <- Route\nCHECK_DEADLOCK FALSE\n'
    if safe: config+='INVARIANT Safe\n'
    if path and fault=="none": config+='INVARIANT Miss\n'
    if live: config+='PROPERTY '+live+'\n'
    cases[name]=mod,config
    if live and fault=="none":
        cases["premise_"+name]=mod,config.replace("PROPERTY "+live,"PROPERTY Reach"+live[1])

case('smoke','Admission AS Preauth Read Proof Reject Failure Refuse',clients=1)
case("fair1","Admission Seek Tick Timeout Refuse Recycle Failure Probe",clients=1,live="P1")

cycle='Admission Seek Tick Timeout Refuse Recycle Failure Probe'
success=' Admission Seek Probe Proof Accept Read TGS GrantService Success Forward Refuse Recycle Tick Timeout'
case('fair2',cycle+' Join Leave Notice Withdrawal',live='P2')
case('fair3',cycle,clients=1,live='P3')
case('fair4',success+' Failure',clients=1,live='P4',mode='good')
case('fair5',success+' File Reject Failure',clients=1,live='P5',mode='repair')
case('fair1grant',success,clients=1,live='P1')
case('fair2grant',success,clients=1,live='P2')
case('fair1wait',cycle+' Join',clients=2,live='P1')
case('fair3idle','Admission Seek Failure Refuse Tick Timeout Probe Leave Notice',clients=2,live='P3')
case('f_hang',cycle,clients=1,live='P1',fault='hang')
case('f_refuseAll',success,clients=1,live='P6',mode='fast',fault='refuseAll',safe=False)
case('f_giveUp',success+' Failure',clients=1,live='P6',mode='fast',fault='giveUp',safe=False)
case('fair7','Admission Seek Probe Proof Tick Timeout Refuse Recycle Failure',clients=1,live='P7',tries=1)
case('f_foreverSpent','Admission Seek Probe Proof Tick Timeout Refuse Recycle Failure',clients=1,live='P7',tries=1,fault='foreverSpent',safe=False)

def path(name, route, goal='TRUE', fault='none', extra='TRUE', full=False, **args):
    menu='' if full else ' '.join(sorted(set(route.replace('|',' ').split())))
    case(name,menu,route,goal,fault=fault,extra=extra,horizon=route.split().count('Tick'),**args)
A='Admission '
J='Join '
D='Failure Refuse '
F=A+D
B=F*2
T='Tick '
P='Proof '
Y='Accept Read '
R='Reject Read '
G='TGS GrantService Read Success '
H=A+P+Y
S=H+G+'Forward '
U=S+T*5+'Forward Refresh '
V=S+T*15+'Forward Refresh ' # with mode='long'
def fault(f,route,**args):
    path('f_'+f,route,fault=f,**args)
fault('stale',B+'Probe',clients=3)
fault('overlap',A+A)
fault('serial',A+J+P+Y+G+'Forward Readmit',short=True)
fault('cancel',A+P+'Leave Notice Cancel')
fault('after',A+P+D+'AfterEnd')
fault('extra',A+P+R+'ExtraProof')
fault('retryReplica',A+P+R+'PrimaryProof')
fault('retryValue',A+P+R+'PrimaryProof')
fault('copyReplica',A+P+R+'PrimaryProof Copy')
fault('repeat',A+P+R+D+A+P)
fault('configured',A+P+'File '+R+'Failure',extra='event\'#"File" \\/ x\'.configured="Q"')
fault('background',S+T*5+'Refresh')
fault('noRefresh',S+T*5+'Forward',full=True)
fault('emptyRefresh',U+G)
fault('skipWay',U+'Renew Decline Read Failure',n=3)
fault('loseWaiter',A+J+'Failure')
path('f_giveUpNow',A+P+Y+'Failure',fault='giveUp')
fault('dropRefresh',U+'Withdrawal')
fault('noPause',U+'Failure Forward Refresh',clients=3,n=3)
fault('again',A+J+'Failure Refuse Readmit')
fault('missingFails','File '+A+'Failure',extra='event\'#"File" \\/ x\'.configured="empty"')
fault('ignore31',H+'TGS RefuseTGT Read '+D+A+'TGS',extra='event\'#"RefuseTGT" \\/ detail\'[1]="31"')
fault('tgtReset',F+H)
fault('early',A+'Failure')
fault('never',F+A+'Failure')
fault('clock',B+'ClockStep')
fault('tunnel',F+A+'Failure')
fault('held',S+A)
fault('noHold',A+P+Y+G)
fault('reuse',A+J*2+P+Y+G+'Forward Forward',clients=3)
fault('coarse',S+'Challenge ResendUpstream')
fault('407',B+'Refuse',clients=3,full=True)
fault('hideStop',A+P+R+D)
fault('hideName',A+'AS NamedError Read '+D)
fault('waitAct',A+P+R+D)
fault('cryAct',B+'Refuse',clients=3)
fault('noRetry',A+D)
fault('blame',A+'AS Silence '+D,full=True)
fault('zero',F+A+D,full=True)
fault('identity',A+P+R+D,full=True)


case('drain1',success,clients=1,live='P1Drain')
case('drain2',success,clients=1,live='P2Drain')
case('drain3',cycle,clients=1,live='P3Drain')
case('three','Admission Join Failure Refuse Void Withdrawal Leave Notice',clients=3)
case('mark','Admission Proof Accept Reject Read Failure Refuse File')
case('time','Admission Seek Probe Failure Refuse Tick Timeout Void',clients=3,horizon=4)
case('login','Admission Join AS Preauth Proof PrimaryProof Copy Accept Reject Read TGS GrantService Success Failure Forward Refuse',clients=1)
case('tickets','Admission Proof Accept Read TGS GrantService Success Failure Forward Refuse Tick Refresh Renew Renewed Decline EarlyTGT EarlyTicket',clients=2,horizon=6,span='any')
case('ticketsFixed','Admission Proof Accept Reject Read TGS GrantService Success Failure Forward Refuse Tick Refresh EarlyTGT EarlyTicket',clients=2,horizon=6,span='any',fixed=True)
case('challenge','Admission Proof Accept Read TGS GrantService Success Failure Forward Refuse Challenge Plain407 Replace Refresh ResendUpstream Tick',clients=3,horizon=2)
case('challengeLeave','Admission Join Proof Accept Read TGS GrantService Success Failure Void Forward Refuse Challenge Replace ResendUpstream Leave Notice Withdrawal',clients=2)
case('tries','Admission Proof PrimaryProof Copy Accept Reject Read Failure Refuse File Tick',clients=2,horizon=4,tries=2)
case('triesRefresh','Admission Proof Copy Accept Read TGS GrantService Success Failure Forward Refuse Tick Refresh',clients=2,horizon=6,tries=1)
case('cache','Admission Join Kinit TGS GrantService Read Failure Success Void Refuse Forward',mode='cache')
case('http','Admission Join Failure Void Refuse Proof Reject NamedError OtherError Read File Tick',clients=2,horizon=2,tries=1)
case('httpCache','Admission Join Failure Void Refuse Kinit TGS NamedError OtherError Read Tick',clients=2,horizon=2,mode='cache')


def answer(code): return f'event\'#"RefuseTGT" \\/ detail\'[1]="{code}"'
Q='event\'#"File" \\/ x\'.configured="Q"'
ordered='(event\' \\in {"Admission","Join"} => detail\'[1]=x.pc+1) /\\ (event\'="Refuse" => detail\'[1]=x.pc-16)'
ask='AS Preauth Read '
path('w_a',A+J*9+ask+P+R+'Failure '+'Refuse '*10,'x.marked="P" /\\ x.count=1 /\\ \\A i \\in Ids : r[i].state="refused"',extra=ordered,clients=10,n=3)
silent='AS Silence '+T*2+'Timeout Refuse '
path('w_b',(A+silent)*3+T*2+'Probe '+silent,'Open /\\ t=10 /\\ Len(audit.starts)=4',n=3,clients=4)
path('w_bEarly',(A+'AS Silence '+D)*3,'Open /\\ t=0',clients=3,n=3)
path('w_cReject',A+P+'File '+R+D+A+P,'x.marked="P" /\\ x.count=1 /\\ a.value="Q"',extra=Q)
path('w_cAccept',A+P+'File '+Y+'TGS','Usable /\\ x.configured="Q"',extra=Q)
path('w_cLost',A+P+'File Lost '+T*2+'Timeout Refuse '+A+P,'a.value="Q" /\\ x.marked=None',extra=Q)
probe=B+T*2+'Probe '
leave='Leave Notice '
path('w_dVoid',probe+leave+'Withdrawal Probe','x.count=N /\\ ~Open /\\ a.active',clients=4)
path('w_dSent',probe+P+leave+Y+G,'x.count=0 /\\ Held',clients=3)
path('w_dJoin',probe+J+leave+P+R+D,'Open /\\ x.marked="P"',clients=4,extra='event\'#"Leave" \\/ detail\'[1]=a.starter')
old=S+T*15+'Forward Refresh Failure '
path('w_e',old+'Forward '+T*2+'Forward Refresh Failure Forward','Held /\\ Open /\\ Usable',mode='long',clients=5,n=1)
path('w_eShort',S+T*15+F+'Refuse','~Held /\\ Open /\\ Usable',mode='long',short=True,clients=3,n=1)
bad='TGS OtherError Read '+D
named='TGS NamedError Read '+D
said=lambda status,retry: f'detail[2].status={status} /\\ detail[2].retry={retry}'
# An unusable reply has the same disposition as an unnamed final error.
unusable = r"""event'#"OtherError" \/ detail'[1]="error" """
badProof=A+P+'OtherError Read '+D
path('w_unusableProof',badProof,r'x.proofs=1 /\ x.count=1 /\ x.marked=None /\ '+said(503,1),tries=2,extra=unusable)
path('w_unusableService',H+bad,r'x.proofs=0 /\ x.count=1 /\ Usable /\ '+said(503,1),tries=2,extra=unusable)
fault('skipBad',H+bad,tries=2,extra=unusable)
fault('refundBad',badProof,tries=2,extra=unusable)
path('w_f7',H+named+(A+named)*2+'Refuse','Open /\\ x.seq=1 /\\ '+said(503,'C'),n=3,clients=4)
path('w_f7last',H+named+(A+named)*2,'Open /\\ '+said(500,-1),n=3,clients=3)
for code in ['20','32','31','44']:
    path('w_f'+code,(H+'TGS RefuseTGT Read '+D)*3,'Open /\\ x.seq=3',n=3,clients=3,extra=answer(code))
path('w_gBefore',A+J+'Failure Refuse Refuse','~a.active')
path('w_gAfter',F+A,'a.active /\\ x.count=1')
path('w_h',A+P+'Reject '+T*2+'Timeout Refuse Late','x.marked=None /\\ ~Usable /\\ x.count=1')
path('w_hTgt',H+'TGS '+T*2+'Timeout Refuse Late','Usable /\\ x.count=1')
path('w_move',A+P+R+D+'File '+A+P+R+'Failure','x.marked="Q"',extra=Q)
path('w_primary',A+ask+P+'Copy '+R+'PrimaryProof '+Y+G+'Forward','x.marked=None /\\ Held')
path('w_told',A+J*2+'Failure Refuse Refuse Refuse','x.count=1 /\\ ~a.active',clients=3,n=3)
path('w_deadline',A+'Seek '+T+J+T+'Timeout Refuse Refuse','t=L /\\ x.count=1')
path('w_renew',U+'Renew Renewed Read '+G,'x.seq=2 /\\ Held')
path('w_decline',U+'Renew Decline Read '+P+Y+G,'x.seq=2 /\\ x.resume=t+C')
path('w_oldKept',U+'Renew Decline Read '+P+R+G,'x.seq=1 /\\ g.renewed /\\ x.marked="P" /\\ x.count=0')
path('w_earlyDue',S+T*5+'EarlyTGT Forward Refresh '+P+Y+G,'x.seq=2 /\\ Held')
path('w_ordinaryDue',S+T*5+A+'Renew Renewed Read '+G+'Forward','x.seq=2 /\\ x.ticket=11 /\\ ~Aged',span='any')
path('w_lateTicket',S+T*4+A+G+'Forward '+T+'Forward Refresh '+P+Y+G,'x.seq=2',clients=3,span='any')
path('w_early',S+T*5+'EarlyTGT EarlyTicket','~Held /\\ ~Usable')
path('w_more',A+'HalfClose AS Resend GrantAS Read '+G+'Forward Challenge ResendUpstream Complete EndpointClose Direct')
path('w_refreshLogin',U+P+Y+G,'x.seq=2 /\\ Held')
path('w_void',A+'File Void Refuse Sleep ClockStep',extra='event\'#"File" \\/ x\'.configured="unreadable"')
path('w_cache','Kinit '+A+G+'Forward',mode='cache')
path('w_stopgap',A+P+R+D+'File File Refuse','x.marked="P" /\\ Stopped',extra='event\'#"File" \\/ x\'.configured=(IF x.pc=6 THEN "empty" ELSE "P")')
path('w_recover',S+A+'TGS RefuseTGT Read '+P+Y+G+'Forward','~Held /\\ x.seq=2',extra=answer('20'),short=True)
path('w_lostEarly',A+P+'Lost '+D+A+P,'t=0 /\\ x.count=1')
path('w_markSuccess',H+bad+T*5+A+P+R+G+'Forward','x.marked="P" /\\ x.count=0',fixed=True)
path('w_copy',A+P+'Copy Copy Copy '+R+D,'x.marked="P" /\\ x.count=1')


path('w_foreign',H+'TGS Referral Read ForeignTGS OtherError Read','x.foreign=0 /\\ Usable')
path('w_rawRate',F+A+'Void Refuse '+A+'Failure','audit.total>N /\\ t=0 /\\ Open',clients=3)
path('w_primaryLost',A+P+R+'PrimaryProof Lost '+T*2+'Timeout Refuse','x.marked="P"')
path('w_cyclePassword',A+P+R+D+'File '+A+P+R+D+'File '+T*2+'Probe '+P,'a.value="P" /\\ x.marked="Q"',clients=3,
     extra='event\'#"File" \\/ x\'.configured=(IF x.pc=6 THEN "Q" ELSE "P")')
path('w_plain',A+P+R+D+'File Refuse','Stopped',extra='event\'#"File" \\/ x\'.configured="P"')
path('w_before',A+'File '+P,'x.configured="Q" /\\ a.value="Q"',extra=Q)
path('w_again',A+P+R+D+'File '+A+P+Y+'TGS Failure','x.marked=None',extra=Q)
path('w_resume',A+P+R+D+'File '+A+P+Y+G+'Forward','Held /\\ x.marked=None',extra=Q)
path('w_resave',A+'File AS OtherError Read Resend',extra='(event\'#"File" \\/ x\'.configured="P") /\\ (event\'#"OtherError" \\/ detail\'[1]="52")')


case('fairFast',success,clients=1,live='P6',mode='fast')
fault('challenge',A+D,full=True)
fault('renewAgain',U+'Renew Decline Read Renew')
fault('retired',H+'TGS RefuseTGT Read TGS',extra=answer('20'))
path('w_proofAfterLeave',A+'AS '+leave+'Preauth Read '+P+R+'Failure','x.marked="P"')
path('w_readFail',A+P+R+'PrimaryProof Reject Read Failure','x.marked="P"')
path('w_bound',B+T*2+'Probe Failure','Open /\\ Len(audit.starts)=N+1',clients=3)
path('w_joinRefresh',U+'Challenge Join AS Preauth Read '+P+Y+G+'ResendUpstream','Held /\\ x.tid=2')
path('w_repeated',A+J+P+Y+G+'Forward Forward','Cardinality(audit.seen)=2')
path('w_close',B+T*2+'Probe '+P+Y+G+'Forward','~Open /\\ x.count=0',clients=3)

# Hand walks with the default threshold, a single KDC and pre-authentication.
# One time unit is 15 seconds for L and C. Calls and reads may share a tick.
def walk(name, route, goal, clients, extra="TRUE", n=3, **args):
    one = r"""(event' \in {"AS","Proof","TGS"} => detail'[1]="primary")"""
    path('w_walk'+name, route, goal, clients=clients, n=n,
         extra=f'({one}) /\\ ({extra})', **args)

oneAS=A+ask+P
oneTGT=oneAS+Y
oneOK=oneTGT+G+'Forward '
oneProbe=(A+'AS '+D)*3+T*2+'Probe '
oneOld=oneOK+T*15+'Forward Refresh AS OtherError Read Failure '
walk('A',A+J*9+ask+P+R+'Failure '+'Refuse '*10,
     'x.marked="P" /\\ x.count=1 /\\ \\A i \\in Ids : r[i].state="refused" /\\ '+said(500,-1),10,ordered)
walk('B',(A+silent)*3+T*2+'Probe '+silent,'Open /\\ t=10 /\\ Len(audit.starts)=4 /\\ '+said(503,'C'),4)
walk('CReject',oneAS+'File '+R+D+oneAS,'x.marked="P" /\\ x.count=1 /\\ a.value="Q"',2,Q)
walk('CAccept',oneAS+'File '+Y+bad+T*6+oneAS,'~Usable /\\ a.value="Q" /\\ x.seq=1',2,Q)
walk('CLost',oneAS+'File Lost '+T*2+'Timeout Refuse '+oneAS,'a.value="Q" /\\ x.marked=None',2,Q)
walk('DVoid',oneProbe+leave+'Withdrawal Probe','x.count=N /\\ ~Open /\\ a.active',5)
walk('DSent',oneProbe+'AS '+leave+'Preauth Read '+P+Y+G,'x.count=0 /\\ Held',4)
walk('DJoin',oneProbe+J+leave+ask+P+R+D,'Open /\\ x.marked="P"',5,'event\'#"Leave" \\/ detail\'[1]=a.starter')
walk('E',oneOld+'Forward '+T*2+'Forward Refresh AS OtherError Read Failure Forward','Held /\\ Open /\\ Usable',5,mode='long',n=1)
walk('EShort',oneOK+T*15+A+'AS OtherError Read '+D+'Refuse','~Held /\\ Open',3,mode='long',short=True,n=1)
walk('F7',oneTGT+named+(A+named)*2,'Open /\\ x.seq=1 /\\ '+said(500,-1),3)
for code in ['20','32','31','44']:
    walk('F'+code,(oneTGT+'TGS RefuseTGT Read '+D)*3,'Open /\\ x.seq=3',3,answer(code))
walk('GBefore',A+'AS '+J+'Failure Refuse Refuse','~a.active',2)
walk('GAfter',A+'AS '+D+A,'a.active /\\ x.count=1',2)
walk('H',oneAS+'Reject '+T*2+'Timeout Refuse Late','x.marked=None /\\ ~Usable /\\ x.count=1',1)

walk('CBefore',A+ask+'File '+P,'a.value="Q"',1,Q)
missing=r"""event'#"File" \/ x'.configured="empty" """
walk('CMissing',A+ask+'File Bar Failure Refuse','x.count=1',1,missing)
walk('CMarked',oneAS+R+D+'File '+A+ask+'File Bar Failure Refuse','x.marked="P" /\\ x.count=2',2,
     r"""event'#"File" \/ x'.configured=(IF x.pc=9 THEN "Q" ELSE "P")""")
walk('I',oneTGT+bad+T*5+oneAS+R+G+'Forward '+A+G+'Forward '+T+'Refuse',
     'x.marked="P" /\\ x.count=0 /\\ ~Usable',4,short=True,fixed=True)
walk('IHeld',oneTGT+bad+T*5+oneAS+R+G+'Forward EarlyTGT Forward',
     'Stopped /\\ Held /\\ ~Usable',3,fixed=True)
path('w_walkJLost',oneAS+R+'PrimaryProof Lost '+T*2+'Timeout Refuse','x.marked="P"',clients=1,n=3)
path('w_walkJAccept',oneAS+R+D+'File '+oneAS+R+'PrimaryProof '+Y+G+'Forward','x.marked=None',extra=Q,n=3)
path('w_pin',A+P+R+'File PrimaryProof '+Y+'TGS Failure','x.configured="Q" /\\ x.marked=None',extra=Q)
path('w_voidAtL',A+'Seek '+T*2+'Void Refuse','x.count=0 /\\ t=L')
path('w_markUntilEnd',A+P+R+D+'File '+A+P+Y,'x.marked="P"',extra=Q)
path('w_missing','File '+A+'Void Refuse','x.count=0 /\\ '+said(500,-1),extra=missing)
path('w_missingOpen',B+'File Refuse','Open /\\ '+said(500,-1),clients=3,extra=missing)
path('w_again503',A+'AS Silence '+D,said(503,1))
path('w_cacheActs',A+'Void Refuse',said(500,-1),mode='cache')
path('w_cacheHides',A+'Void Refuse',said(503,1),mode='cache')
path('w_unserved',H+bad+A+'TGS RefuseTGT Read Failure Refuse '+T*2+'Probe AS','~Open',clients=3,extra=answer('31'))
path('w_again31',S+A+'TGS RefuseTGT Read AS OtherError Read TGS',short=True,extra=answer('31'))
path('w_doubtBar',H+bad+T*5+A+P+R+G+'Forward '+A+'TGS RefuseTGT Read TGS',
     'g.doubted /\\ Stopped',clients=3,short=True,extra=answer('31'),fixed=True)
path('w_otherPrimary',A+P+R+'PrimaryProof OtherError Read Failure','x.marked="P"',
     extra=r"""event'#"OtherError" \/ detail'[1]="error" """)
path('w_barOld',H+bad+T*5+A+ask+'File Bar '+G+'Forward','x.count=0',extra=missing,fixed=True)
path('w_markOpen',H+bad+T*5+A+P+R+D+'Refuse','Usable /\\ Stopped /\\ Open /\\ detail[2].kind="internal"',clients=3,fixed=True)
path('w_continue',A+P+'Preauth Read Copy '+Y+G+'Forward')
fault('admissionOnly',A+ask+'File '+P,extra=Q)
fault('setOnRead',A+P+R)
fault('liftOnRead',A+P+R+D+'File '+A+P+Y,extra=Q)
fault('successUnmarks',H+bad+T*5+A+P+R+G,fixed=True)
fault('editClears',A+P+R+D+'File',extra=Q)
fault('replaceNew',A+'AS GrantAS Read TGS RefuseTGT Read AS',extra=answer('20'))

def recording(name,rows,n):
    def seq(v):
        return '<<'+','.join(map(seq,v))+'>>' if isinstance(v,tuple) else literal(v)
    mod='---- MODULE Run ----\nEXTENDS Trace\nRoute == <<>>\nInput == '+seq(rows)+'\n====\n'
    menu='Admission Join Probe AS Preauth Proof Accept Reject PrimaryProof Read TGS GrantService Failure Void Success Forward Refuse Challenge Plain407 Replace Refresh ResendUpstream'
    const=dict(N=n,C=2,L=2,Tries=0,Pause=3,Clients=2,Horizon=0,Span='shared',Fixed=False,Mode='password',
               Live=False,Fault='none',Menu=menu.split())
    cfg='SPECIFICATION TraceSpec\nCONSTANTS\n'+''.join(f' {k} = {literal(v)}\n' for k,v in const.items())
    cases['trace_'+name]=mod,cfg+' Plan <- Route\n Record <- Input\nCHECK_DEADLOCK FALSE\nINVARIANT Safe Unmatched\n'
arr=('Arrive',1,'connect')
again=('Arrive',2,'connect')
proof=('Proof',('other','P'))
reject=('Reject',('24','other'))
refusal=('Refuse',1,(503,'internal'))
stopped=lambda i: ('Refuse',i,(500,'configuration'))
refusal407=('Refuse',1,(502,'407'))
recording('legal',(arr,('AS',('other','-')),('Preauth',('25','other')),proof,
    ('Accept',('accept','other')),('TGS',('primary',1)),('GrantService',('service','primary')),('Forward',1,(0,1))),3)
recording('open',(arr,('AS',('primary','-')),refusal,again,('AS',('primary','-'))),1)
recording('marked',(arr,proof,reject,('PrimaryProof',('primary','P')),stopped(1),again,proof),3)
recording('stopped',(arr,proof,('Reject',('24','other')),stopped(1),again,stopped(2)),3)
recording('hidden',(arr,proof,('Reject',('24','other')),refusal,again,stopped(2)),3)

# 16. A 407 to the first message, or to a second one from a ticket just granted.
grant=(('AS',('other','-')),('Preauth',('25','other')),proof,('Accept',('accept','other')),
       ('TGS',('primary',1)),('GrantService',('service','primary')))
first=(arr,*grant,('Forward',1,(0,1)),('Challenge',(1,)))
recording('again',(*first,('ResendUpstream',1,(0,2)),('Challenge',(1,)),refusal407),3)
recording('lazy',(*first,refusal407),3)
recording('third',(*first,('ResendUpstream',1,(0,2)),('Challenge',(1,)),('ResendUpstream',1,(0,3))),3)

post=(('Arrive',1,'plain'),*grant,('Forward',1,(0,1)),('Plain407',(1,)))
recording('plain',(*post,refusal407),3)
recording('plainBlame',(*post,refusal),3)
recording('plainTwice',(*post,('ResendUpstream',1,(0,2))),3)

path('w_askPrimary',A+ask+P+R+ask+'PrimaryProof '+Y+G+'Forward','x.marked=None',
     extra=r"""(event'="Proof" => detail'[1]="other") /\ (event'="AS" => detail'[1]=(IF x.pc=1 THEN "other" ELSE "primary"))""")
path('w_oldFallback',H+bad+T*5+A+'AS OtherError Read TGS','a.value="P" /\\ g.id=1',fixed=True,extra=r"""event'#"OtherError" \/ detail'[1]="error" """)
path('w_BothLeft',A+J+leave+leave+'Withdrawal','~a.active')
path('w_earlierCleared',A+P+R+D+'File '+A+P+Y+'TGS '+T*2+'Timeout Refuse Late',
     'x.marked=None /\\ Usable',extra=Q)
path('w_timeoutJoin',A+'Seek '+T*2+J+'Timeout Refuse Refuse','x.count=1')
path('w_rejectLift',A+P+R+D+'File '+A+P+R+'PrimaryProof '+Y+'TGS Failure',
     'x.marked=None',extra=Q)

# 6(d), 7. The home ticket can serve via a retained referral.
via=H+'TGS Referral Read ForeignTGS GrantService Read '
unsent=H+bad+T*5+A+'Renew RefuseTGT Read '
barred=H+bad+T*5+A+P+R+G+'Forward '+A+'TGS RefuseTGT Read TGS'
path('w_via',via+'Success Forward '+A+'TGS RefuseTGT Read '+P+Y+G+'Forward',
     'x.seq=2',short=True,extra=answer('20'))
path('w_oldReferral',H+'TGS Referral Read ForeignTGS '+D+T*5+H+'ForeignTGS GrantService Read Success Forward',
     '~g.served /\\ x.seq=2')
path('w_doubtPersists',barred+' GrantService Read Success Forward File '+A+'AS',
     '~g.doubted',short=True,clients=4,extra=f"({answer('31')}) /\\ ({Q})",fixed=True)
for code in ['20','32','31','44']:
    path('w_renew'+code,unsent+'Failure','Open',extra=answer(code))
fault('ignoreReferral',via)
fault('renewBypass',unsent,extra=answer('31'))
fault('forgetDoubt',H+'TGS RefuseTGT Read Failure',extra=answer('44'))
fault('clearOnReuse',barred,clients=3,short=True,extra=answer('31'),fixed=True)
fault('typedStop',A+P+R+D+A,mode='typed')
fault('wrongRow',H+bad+T*5+A+P+R+G,fixed=True)
case('f_dropGrant',success.replace('Refuse',''),clients=1,short=True,
     live='P6',mode='fast',fault='dropGrant',safe=False)

# 16. A held ticket that the upstream refuses. Client 1 got the ticket in its attempt.
swap='Challenge Replace '+G+'ResendUpstream '
path('w_407fresh',S+'Challenge ResendUpstream Complete','x.tid=1 /\\ r[1].sent=2')
path('w_407replace',S+'Forward '+swap+'Complete','x.tid=2 /\\ x.seq=1 /\\ r[2].sent=2')
path('w_407newer',S+'Forward Forward '+swap+'Challenge ResendUpstream','x.tid=2 /\\ r[3].sent=2 /\\ ~r[3].was',clients=3)
path('w_407pause',S+'Forward '+swap+'Forward Challenge ResendUpstream Challenge Refuse','x.tid=2 /\\ r[3].state="refused"',clients=3,
     extra=r"""event'#"Challenge" \/ detail'[1]=(IF x.pc<12 THEN 2 ELSE 3)""")
path('w_407later',S+'Forward '+swap+T*2+'Forward '+swap,'x.tid=3',clients=3,extra=r"""event'#"Challenge" \/ detail'[1]=(IF x.pc<12 THEN 2 ELSE 3)""")
path('w_407down',S+'Forward Challenge Replace TGS Silence Forward '+T*2+'Timeout ResendUpstream Forward','Held /\\ x.tid=1 /\\ r[2].sent=2 /\\ r[2].finals=0',clients=4,extra=r"""event'#"Challenge" \/ detail'[1]=2""")
path('w_407plain',S+'Forward Plain407 Refresh Refuse '+G,'x.tid=2',extra=r"""event'#"Plain407" \/ detail'[1]=2""")
path('w_407stopped',V+P+R+'Failure '+T*2+'EarlyTGT Forward Challenge ResendUpstream','x.marked="P" /\\ ~Usable /\\ Held',clients=3,mode='long',fixed=True,extra=r"""event'#"Challenge" \/ detail'[1]=3""")
path('w_407open',S+'Forward '+T*5+'EarlyTGT Forward Challenge Replace Failure ResendUpstream Challenge ResendUpstream','Open /\\ Held',clients=3,n=1,extra=r"""event'#"Challenge" \/ detail'[1]=(IF x.pc<18 THEN 3 ELSE 2)""")
two=r"""event'#"Challenge" \/ detail'[1]=2"""
fault('lazy407',S+'Challenge Refuse')
fault('wait407',S+'Challenge Replace')
fault('refuseKept',S+'Forward Challenge Replace Failure Refuse',extra=two)
fault('plainAgain',S+'Challenge ResendUpstream Plain407')
fault('third407',S+'Challenge ResendUpstream Challenge ResendUpstream')
fault('drop407',S+'Forward Challenge',extra=two,n=3)
fault('login407',S+'Forward Challenge Replace AS',extra=two)

# 15. The limit on password proofs.
lost=A+P+D
path('w_tired',lost+'Refuse '+T*3+A+P,'x.proofs=1 /\\ t=3',tries=1,n=3,clients=3)
path('w_tiredRest',lost+T+'Refuse',said(503,2),tries=1,n=3)
path('w_tiredOpen',lost+T+'Refuse','Open /\\ '+said(503,3),tries=1,n=1,pause=4)
path('w_openLonger',lost+'Refuse','Open /\\ '+said(503,2),tries=1,n=1,pause=1)
path('w_tiredFile',lost+'File Refuse','x.configured="Q" /\\ x.marked=None',tries=1,n=3,extra=Q)
path('w_tiredRefresh',V+P+'Failure '+T*2+'Forward','Held /\\ ~a.active /\\ x.proofs=1',tries=1,n=3,clients=3,pause=8,mode='long')
path('w_tiredOld',H+bad+T*5+lost+A+G+'Forward','x.proofs=1 /\\ Usable',tries=1,n=3,clients=3,fixed=True)
path('w_refund',A+P+'Copy '+Y+'TGS Failure','x.proofs=1',tries=3,n=3)
fault('copyFree',A+P+'Copy',tries=1)
fault('refundAll',A+P+'Copy '+Y+'TGS Failure Refuse '+T*6+A+P+'Copy',tries=2,pause=8,n=3)
fault('shortPause',lost+T*2+A+P,tries=1,n=3)
fault('shortRetry',A+P+D,tries=1,n=1)
fault('editTries',lost+'File '+A+P,tries=1,n=3)

# 3. The proxy no longer waits for an answer, and the attempt goes on or ends at once.
quiet='Abandon '
doubt=H+'TGS RefuseTGT Read '+D+A
path('w_quitDoubt',doubt+'AS '+quiet+G+'Forward','x.seq=1 /\\ Held /\\ x.count=0',n=3,extra=answer('44'))
path('w_quitRenew',U+'Renew '+quiet+P+Y+G,'x.seq=2 /\\ Held')
path('w_quitBoth',U+'Renew '+quiet+P+quiet+G,'x.seq=1 /\\ g.renewed /\\ x.marked=None /\\ x.proofs=1',tries=3)
path('w_quitThenRenew',U+'AS '+quiet+'Renew Renewed Read '+G,'x.seq=2')
path('w_quitLate',A+P+quiet+'Late Failure Refuse','x.marked=None /\\ x.count=1 /\\ x.proofs=1',tries=3)
path('w_seek',A+'AS Preauth Read Seek '+T+P+Y,'Usable /\\ t=1')
case('quit','Admission AS Preauth Proof Accept Reject Read Abandon Late Renew Renewed Decline TGS GrantService RefuseTGT Success Failure Forward Refuse Refresh Seek Tick',clients=2,horizon=6)
case('quitTries','Admission Proof PrimaryProof Copy Accept Reject Read Abandon Late Failure Refuse File Tick',clients=2,horizon=4,tries=2)
case('fair1quit',cycle+' AS Abandon Late',clients=1,live='P1')
case('fair2quit',cycle+' AS Abandon Join',live='P2')
case('fair7quit','Admission Seek Probe Proof Abandon Tick Timeout Refuse Recycle Failure',clients=1,live='P7',tries=1)
fault('proveAgain',A+P+quiet+P)
fault('refundLost',A+P+leave+quiet+'Failure '+A+P,tries=1,n=3)
fault('lateMark',A+P+quiet+'Late')
fault('lateGrant',A+P+quiet+'Late')
fault('dawdle',A+ask+T)
path('f_quitEmpty',U+'Renew '+quiet+G,fault='emptyRefresh')

# A mutant must fail its own check. A parser or JVM error never counts.
checks = {
    "S11 refusal or duplicate": "407",
    "S3 stale read": "admissionOnly",
    "S2 forbidden packet": "after",
    "S5 login": "login407",
    "S5 uncalled": "background",
    "R6 no refresh": "noRefresh",
    "R3 dropped refresh": "dropRefresh",
    "S14 refresh rate": "noPause",
    "R2 not told": "again",
    "R8 missing counted": "missingFails",
    "R16 no second try": "lazy407 refuseKept",
    "R6 not replaced": "emptyRefresh quitEmpty",
    "R6 way skipped": "skipWay",
    "R2 waiter lost": "loseWaiter",
    "R3 gave up": "giveUpNow",
    "R16 second wait": "wait407",
    "R16 sent again": "third407 plainAgain",
    "R15 proof limit": "copyFree refundAll shortPause editTries refundLost",
    "R15 unearned refund": "refundBad",
    "R13 false cause": "blame",
    "R13 wait or act": "hideStop hideName waitAct cryAct noRetry",
    "S10 sent void": "cancel",
    "R12 challenge": "challenge",
    "R9 cooldown": "clock early never",
    "S12 replay": "coarse reuse",
    "S3 wrong mark": "configured editClears liftOnRead setOnRead successUnmarks lateMark",
    "S4 proof budget": "extra proveAgain retryReplica retryValue",
    "S4 copy": "copyReplica",
    "R3 idle": "dawdle",
    "R3 late answer": "lateGrant",
    "S9 deadline": "hang",
    "R10 ticket ignored": "held",
    "R10 ticket dropped": "noHold drop407",
    "R14 leak": "identity",
    "R7 skipped recovery": "ignore31",
    "S1 overlap": "overlap",
    "S6 renewal": "renewAgain",
    "S3 stopped proof": "repeat",
    "R7 continued": "replaceNew",
    "S6 retired": "retired",
    "R2 lost success": "serial",
    "R1 stale admission": "stale",
    "S7 count": "tgtReset wrongRow skipBad",
    "S13 tunnel": "tunnel",
    "R13 retry": "zero shortRetry",
    "R7 referral": "ignoreReferral",
    "R7 unserved": "renewBypass",
    "R7 lost doubt": "forgetDoubt clearOnReuse",
    "R1 typed stop": "typedStop",
    "temporal": "dropGrant refuseAll giveUp foreverSpent",
}
expected = {'f_'+f: reason for reason,names in checks.items() for f in names.split()}
expected['trace_legal']=expected['trace_stopped']=expected['trace_again']=expected['trace_plain']='Unmatched'
# Small independent clocks and cache model. The witness must reach a
# successful retry after replacement and issue all four tokens.
for fault_name, invariant in {
    'none': 'pass', 'reopen': 'Cooldown', 'wallTimer': 'Cooldown',
    'staleCache': 'Cache', 'keepUnusable': 'Service', 'skipFailure': 'Service',
    'noRetry': 'Service', 'highWater': 'Current', 'reuse': 'Distinct',
    'witness': 'Miss',
}.items():
    name='credentials_'+fault_name
    expected[name]=invariant
    planted='none' if fault_name=='witness' else fault_name
    invariants='Cooldown Service Cache Current Distinct'
    if fault_name=='witness': invariants+=' Miss'
    cases[name]=('---- MODULE Run ----\nEXTENDS Credentials\n====\n',
                 f'SPECIFICATION Spec\nCONSTANT Fault = "{planted}"\n'
                 f'CHECK_DEADLOCK FALSE\nINVARIANT {invariants}\n')
here=Path(__file__).resolve().parent
jar=Path(os.environ['TLA2TOOLS']).resolve()

def run(name):
    mod,cfg=cases[name]
    want=('Miss' if name.startswith('w_') else 'temporal' if name.startswith('premise_')
          else expected.get(name,'pass'))
    with TemporaryDirectory() as tmp:
        root=Path(tmp)
        for file in ['Breaker.tla','Trace.tla','Credentials.tla']:
            shutil.copyfile(here/file,root/file)
        (root/'Run.tla').write_text(mod)
        (root/'Run.cfg').write_text(cfg)
        cmd=[os.getenv('JAVA','java'),'-Xmx3g','-XX:ActiveProcessorCount=1',
             '-XX:+UseParallelGC','-Djava.io.tmpdir='+tmp,'-XX:TieredStopAtLevel=1',
             '-cp',str(jar),'tlc2.TLC','-workers','1','-fp','0','-seed','1','Run']
        result=subprocess.run(cmd,cwd=tmp,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True)
    log=result.stdout
    got='error'
    inv=re.search(r'Error: Invariant (\w+) is violated\.',log)
    if result.returncode==0 and 'No error has been found' in log:
        got='pass'
    elif result.returncode==13 and 'Temporal properties were violated' in log:
        got='temporal'
    elif result.returncode==12 and inv:
        got=inv[1]
        if got=='Safe':
            got=re.findall(r'violation = "([^"]+)"',log)[-1]
    count=re.findall(r'(\d+) distinct states',log)
    print(name,got,'want',want,'states',count[-1] if count else '-',flush=True)
    if got!=want:
        print(log[-1800:],file=sys.stderr)
    return got==want

if __name__=='__main__':
    chosen=[name for name in cases if not sys.argv[1:] or re.search(sys.argv[1],name)]
    with ThreadPoolExecutor(max_workers=2) as pool:
        results=list(pool.map(run,chosen))
    print(sum(results),'of',len(results),'as expected')
    sys.exit(0 if all(results) else 1)
