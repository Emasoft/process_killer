---
trdd-id: EFSDSDT1
title: Keep the Mac responsive - CPU hogs, strays, zombies, AI models
column: testing
status: tasked
created: 2026-12-27T19:40:22+0100
updated: 2026-12-28T02:01:24+0100
current-owner: main-agent@process-killer
created-by: main-agent@process-killer
task-type: feature
min-approval-requirement: none
assignee: main-agent@process-killer
mandate: true
mandated-by: none
approved: true
approval-judge: main-agent@process-killer
approval-datetime: 2026-12-27T19:40:22+0100
unblock-when: [decision: owner decides whether CPU hogs are killed by default]
---

# Keep the Mac responsive - CPU hogs, strays, zombies, AI models

OWNER 2026-12-27 (verbatim): "i want you to improve the process-killer by preventing the system to become unresponsive for prolonged time. so not only killing processes that are leaking too much memory to the point of filling all the ram, but also those that are making the cpu cores running at 100% or above (multiple cores at 100%), or worse, of course only if for a prolonged time (like 2 minutes, but it depends..). also it must kill all zombie processes still ocfupying memory or node processes still running as stray processes. check this two skills/mods source codes and copy from them, only on a scale of the whole system, not only limited to an instance of claude: /node-close and /rest-in-pid"

OWNER 2026-12-27 (verbatim): "the loading of ai models is a special case and must be detected. being it via llama.cpp, mlx-serve, mlx-vml, vmlx, diffusion.cpp, mplx, lmstudio, llm-ext, etc. just detect them all"

## Measured, macOS 27.2, 14 cores
- setpriority(PRIO_DARWIN_PROCESS, pid, PRIO_DARWIN_BG) made a running process 3 to 6 times slower and was fully reversible. Children started afterwards inherit it, children that already run do not.
- A zombie holds no memory, ignores SIGKILL, and goes away only when its parent collects it or ends.
- One psutil.cpu_percent(interval=1) read 95 percent at a real 22. The difference of the cpu_times counters matches top.
- node-close (Node or a node_modules tool, parent gone) would match a live AgentLensPro server. rest-in-pid (the session in CLAUDE_PID ended) would do so once that session ends. Both therefore got the rule that a listening process is kept.
- MLX with 1024 MB allocated: 32 MB RSS, 1120 MB footprint.
- psutil children() per process made pressure relief take 4 s for 730 processes.
- nohup shows in kinfo_proc p_sigignore, except for Node, which resets it.

## Design
The README describes the behaviour. Decisions behind it:
- Judge process groups, because a build is many short processes.
- Slow first, kill later: ends no build that only needs time, and answers the owner's 'it depends'.
- Back-off: each new slowing of the same group lasts twice as long, else a build swings between fast and slow.
- What cannot be read is not judged: unknown launchd user, denied environment, lsof timeout all spare the process.
- Deviation from the order: fewer than 50 zombies per parent are only logged, because they hold no memory and only their parent could be killed.

## Variants not taken
- The two mods as they are: they work inside Claude Code only.
- Kill at two minutes without slowing: ends every long build.
- nice: does not move a process to the efficiency cores.

## Quality limits, set before the build
- Planted hog, group hog, Node stray, Claude leftover and zombie parent are found. Planted servers, nohup job, AI stand-ins, exempt, protected and front processes are spared. Result: met, tests/test_guards.py; 17 of 17 removed protections turn a test red.
- Dry run on a real Mac without a wrong target.
- Own cost below 2 percent of one core. Result: 0.8 percent.
- 2026-12-27, after the review: the kill time counts only while the Mac is busy, because a job slowed down earlier would have died about 30 s after another program filled the CPU. Claude sessions, tmux, PM2 and nohup jobs are slowed down at most. 23 of 23 removed protections turn a test red.
- 2026-12-27, second review: slow mode spreads to children in other process groups, so every process that got it is tracked and restored, by the flag PROC_FLAG_EXT_DARWINBG. All listings ask psutil for the same fields, because it shares one info per process: memory pressure would have stopped the monitor. The CPU time of finished children counts for their parent, else a build of short jobs shows 2 percent. Unreadable sessions and silent lsof spare the process. 36 of 36 removed protections turn a test red. The figure of 23 above counted one of them twice.
- 2026-12-27, third review: a slowed parent that ended before its child was seen left the child slow. Such children are now adopted in the same cycle. 38 of 38 removed protections turn a test red. Own cost measured again: 0.37 percent of a core for both guards, 722 processes, not as root. Check of the measurement: a one-core load reads 100, a build of short jobs 97, the Notes indexer 185 to 196 with top at 190. The one-hour dry run must name the Notes indexer with default settings, both planted strays, and nothing planted to be kept.
- 2026-12-27, dry run of 60 minutes at a load of 100 with default settings: both planted strays named, planted server and live session spared, no wrong target. Eight different groups would have been slowed, none killed. Own cost 2.1 percent of a core with 1000 processes: above the limit of 2, so not met. A fifth of it was one needless question per process, now removed; to be measured again.
- 2026-12-27, found under that load: a slowed hog gets 0.2 to 1 percent of a core, and the guard took that for calm. Two signals were compared on hogs, light and idle programs, slowed or not. ri_runnable_time is updated late for a starved process (38, 145, 57 percent for the same hog). pti_numrunning read 1 in 25 of 25 samples for hogs, and 0.00 to 0.04 on average for the others at full speed, for 2 microseconds a call: taken. A light program that is slowed reads 1 as well, because it starves; therefore the app in front and Claude sessions are released early.
- 2026-12-27, next dry run, limits set before it starts: no wrong target in 60 minutes, both planted strays named, own cost below 2 percent of one core.
- 2026-12-27, 22:30, real run of 1f0825d with 8 planted hogs at a load of 220 to 350: the guard did nothing in 15 minutes. The Mac was at thermal pressure level Heavy and macOS took 0 to 6 of the 10 performance cores out of use, changing within seconds (kern.sched_recommended_cores). psutil counts those cores as idle, so a saturated Mac read 29 to 80 percent busy, below --cpu-high.
- Plan for that, written before the build. Goal: a Mac on which programs wait for a core counts as busy. Variants: A, usage divided by the recommended cores: rejected, the mask changes faster than the guard looks. B, load average: rejected, it counts background programs and lags by a minute. C, threads that have or want a core, without those in background priority: chosen, 0.06 percent of a core. D, judge hogs by that number too: prototype over 165 s flagged 55 groups, Finder, Safari and iTerm2 among them, against 0 by usage; rejected, it cannot tell a hog from its victims.
- Second part of the plan: a program that is a hog again after its try at full speed is killed when it may be killed, because the order was to kill hogs, and without that a starving hog would never be. Variant rejected: kill at the end of the slow time without a try, because a light program starves too and would be killed.
- Limits for both, set before the first result: a planted hog group is slowed within 4 minutes and killed within 12 while the Mac is saturated; a planted program that turns light after it was slowed is alive at the end and at full speed; the Mac counts as busy in at least 9 of 10 looks while more normal threads want a core than there are cores; a background backlog alone does not make it busy; own cost with helpers below 2 percent of a core.
- 2026-12-27, 23:00: the real run of ae3b609 uses --cpu 10, not the default 90, because 8 planted endless loops got only 11 to 75 percent of a core before. It was lowered after that result, so a pass shows that slowing, trying and killing work under a real overload, not that the default limit finds such a hog. Whether it does depends on the load: the same group reached 98 percent of a core in a later sample.
- 2026-12-27, 23:08: that run did not kill the hog, because the guard was shown only the 16 planted programs and so took the Mac for calm. In the repeat it sees every process and is barred from touching any but the planted ones. Checked on its own with the full list: 58 to 101 normal threads wanted a core, and the guard called the Mac busy.
- 2026-12-27, 23:09 to 23:23, real run of ae3b609 with --cpu 10 at a load of 121 to 170, the guard seeing the whole Mac: hog group slowed after 3 min 5 s, to 0 percent of a core, tried after 3 min 10 s more, killed 2 min 12 s later, 8 min 27 s after the start (limits 4 and 12 minutes). The program that had turned light got its speed back and lived. own cost with real slowing: 1.96% of a core, helpers not measured (psutil reports 0 for them on macOS), 1088 processes. Touched something else: [].
- Limits of what the real run of 23:09 shows. The hog read 32 to 84 percent of a core during its try, so the default --cpu 90 would very probably not have killed it. Other programs were protected beforehand, so it says nothing about the choice of targets; the dry run does. My own tests ran at the same time and were part of the load. The hot-Mac rule is shown by the kill after samples of 55 to 74 percent CPU in use, not by the separate check at 23:06, where 91 to 98 percent was in use. The cost limit is not yet met: helpers were not counted. Before the merge: all 58 protection checks again on the final tests, and the real run again with helpers counted.
- 2026-12-28, 00:00, dry run of 5f8393c after 12 minutes: 2.34 percent of a core and 0.13 for helpers, with 1153 processes at a load of 159. Limit of 2 not met, dry run stopped. It had named both planted strays and nothing else to be killed. The leak rule raised 110 warnings in 18 minutes, for claude, git, bun and others. A needless check per process was removed; the dry run, the real run and the 58 protection checks start again on the new code.
- 2026-12-28, 00:30, correction: the stopped dry run had a later sample of 2.82 percent and 0.10 for helpers, 2.92 in total; my own profiling ran beside it. 1f0825d and 5f8393c cost the same side by side (2.68 and 2.65), so the rise came from the state of the Mac, not from the code. psutil's listing took 103 of about 200 ms per cycle; own listing with one sysctl: 4.5 ms, same data for 1100 processes. A cycle now takes 73 ms. The queue stops when the dry run costs more than 2 percent.
- 2026-12-28, 00:45: the 4.5 ms were from the prototype; the shipped listing takes 6 ms, psutil 103. Side by side a cycle takes 60 ms, against 106 in 5f781cd. Why the cost rose inside the stopped dry run (about 3.3 percent in its second interval) is not proven. The queue therefore checks the cost of each interval, not only the average.
- 2026-12-28, 00:58, dry run of 0d5865d: the limit 'both planted strays named, nothing planted to be kept' is only half met here. Something else on this Mac ended five of the planted programs that carry a CLAUDE_PID (leftover and server twice, the live one once) before the tool judged them; rest-in-pid is suspected, not proven, and does not explain the live one. In its place counts a separate test of the same code with 700 simulated seconds: only the leftover was named, server and live program were kept.
- 2026-12-28, 01:52, results for 0d5865d. Cost of the dry run per interval, helpers included: 1.00, 1.20, 1.34, 1.26, 1.75 percent, the last at a load of 800: met. Real run: hog slowed after 2 min 15 s and killed after 7 min 22 s with --cpu 10, the light program lived, nothing else was touched. Its helper figure of 2.53 percent is not valid, because it contains the CPU time of the planted programs, which are children of the test. Limit 'no wrong target': NOT met. The dry run named a live AgentLensPro server as claude-leftover 2.5 minutes after its start. It would also have killed, with reason=cpu, the fastedit test suite of another session twice and a trufflehog scan of unknown origin three times; those follow from the order to kill hogs, and the owner has to decide on them.

## Not verified
Run as root, app in front and launchd jobs as root, a real AI model under load, relief of a really overloaded Mac.

## Approval log

- 2026-12-27T19:40:22+0100 — MANDATE issued by main-agent@process-killer (min-approval-requirement: none). Pre-approved: issuer authority >= required approver. No approval request was sent.
- 2026-12-27T23:47:07+0100 — column → testing. Code complete at f5f9d5f. Waiting for GitHub, the one-hour dry run, the real run with full cost, and 58 protection checks.
