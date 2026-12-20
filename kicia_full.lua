--[[
Kicia Full — ship build, silent off. Ember UI. Diagnostics + ping prediction + AC bypass (toggle, off).

DEFAULT STATE: No metatable hooks, no __namecall, no __index spoof, no ESP GUI, no AC bypass.
All features off. Hook installation is lazy (on toggle ON) and reversible.

Silent aim is OFF and the whitelist is empty. To arm it:
  1. Enable RemoteSpy (and Anti-kick or Cloak to install the namecall hook),
     join RIVALS on an unlinked alt.
  2. One click on an enemy — copy every [RSPY] line from that frame.
  3. Five seconds of walking, no shooting — copy every [RSPY] line.
  4. Remotes that fire only on click are whitelist candidates.
     Remotes that fire on walk are movement — never whitelist.
  5. From the click frame, the V3 values show the vector order:
       V3(muzzle),V3(aim),number  -> vector_index = 2
       V3(aim),V3(muzzle),number  -> vector_index = 1
  6. Fill Settings.silent_remote_names:
       { name = "<exact_remote_name>", vector_index = <n> }
  7. Enable silent. Verify on the alt first. Then — and only then —
     decide whether the main account runs this build at all.

RIVALS carries permanent HWID bans for confirmed exploit use.
Same-machine alt is not a shield. Unlinked machine + network only.

AC bypass is a reactive patch (Onyx pattern): setmetatable hook blocking
MiscellaneousController weak tables, LocalScript3 kick-function scan,
NetworkClient anti-cheat child destroy, ErrorPrompt hide. It works until
RIVALS changes the detection path. Default OFF — toggle flips it on.
]]

--==========================================================================
--  Version guard
--==========================================================================
local SCRIPT_VERSION = "1.3.0"
do
    local previous = getgenv().KiciaFull
    if type(previous) == "table" then
        local running = tostring(previous.Version or "")
        if running == SCRIPT_VERSION then
            warn("[Kicia Full] already running version " .. running .. " — unload it or run a newer build.")
            return
        end
        warn("[Kicia Full] replacing running build " .. (running ~= "" and running or "unknown") .. " with " .. SCRIPT_VERSION)
        if type(previous.destroy) == "function" then pcall(previous.destroy) end
    end
end

if not game:IsLoaded() then game.Loaded:Wait() end

local genv = (getgenv and getgenv()) or _G
local K = {
    destroyed = false, _cloak = {}, Version = SCRIPT_VERSION,
    _old_namecall = nil, _our_namecall = nil,
    _old_index = nil, _spoof_hook = nil,
    _old_getgc = nil, _old_gti = nil,
    _in_identity = false,
    _old_setmetatable = nil, _ac_bypass_on = false, _ac_conns = {},
}
genv._KiciaFull = K

local Players            = game:GetService("Players")
local ReplicatedStorage  = game:GetService("ReplicatedStorage")
local ReplicatedFirst    = game:GetService("ReplicatedFirst")
local RunService         = game:GetService("RunService")
local UserInputService   = game:GetService("UserInputService")
local TweenService       = game:GetService("TweenService")
local HttpService        = game:GetService("HttpService")
local Stats              = game:GetService("Stats")
local GuiService         = game:GetService("GuiService")
local lp                 = Players.LocalPlayer

--==========================================================================
--  Executor probes (double-pass)
--==========================================================================
local function probe(name)
    local v
    pcall(function() v = genv[name] end)
    if type(v) ~= "function" then pcall(function() v = genv[name] end) end
    if type(v) == "function" then return v end
    local ok, r = pcall(function() return getfenv(0)[name] end)
    if ok and type(r) == "function" then return r end
    return nil
end

local newcclosure_        = probe("newcclosure")
local hookfunction_       = probe("hookfunction")
local getrawmetatable_    = probe("getrawmetatable")
local setreadonly_        = probe("setreadonly")
local gethui_             = probe("gethui")
local getgc_              = probe("getgc")
local getconnections_     = probe("getconnections")
local getnamecallmethod_  = probe("getnamecallmethod")
local getthreadidentity_  = probe("getthreadidentity") or probe("getidentity")
local setthreadidentity_  = probe("setthreadidentity") or probe("setidentity")
local clonefunction_      = probe("clonefunction")
local setstackhidden_     = probe("setstackhidden")

local function nc(fn)
    if newcclosure_ then
        local ok, c = pcall(newcclosure_, fn)
        if ok then
            if setstackhidden_ then pcall(setstackhidden_, c, true) end
            pcall(debug.setinfo, c, "s", "[C]")
            pcall(debug.setinfo, c, "n", "")
            return c
        end
    end
    return fn
end

local function clonefn(f)
    if clonefunction_ and f then
        local ok, r = pcall(clonefunction_, f)
        if ok and r then return r end
    end
    return f
end

--==========================================================================
--  Diagnostics — pcall wrapper, session log, crash report, heartbeat, crumbs
--==========================================================================
do
    local env = getgenv()
    local oldPcall = env.__KiciaOrigPcall or pcall
    env.__KiciaOrigPcall = oldPcall
    local S = { total = 0, keys = {}, nkeys = 0, new = {}, lines = 0, dropped = 0, busy = false }
    K.Swallowed = S
    local function describe(f)
        if type(f) ~= "function" then return "?" end
        local ok, src, line = oldPcall(debug.info, f, "sl")
        if ok then return tostring(src) .. ":" .. tostring(line) end
        return "?"
    end
    local function report(f, err)
        if S.busy then return end
        S.total += 1
        local key = type(err) == "string" and err or tostring(err)
        local e = S.keys[key]
        if e then e.n += 1 return end
        if S.nkeys >= 600 then S.dropped += 1 return end
        S.busy = true
        e = { n = 1, where = describe(f), msg = string.sub(key, 1, 300) }
        S.keys[key] = e
        S.nkeys += 1
        S.new[#S.new + 1] = e
        S.busy = false
    end
    local function finish(f, ok, ...)
        if not ok then report(f, (...)) end
        return ok, ...
    end
    local function wrapped(f, ...)
        return finish(f, oldPcall(f, ...))
    end
    env.pcall = wrapped
    K.onUnload_pcall = function()
        if env.pcall == wrapped then env.pcall = oldPcall end
    end
end

do
    local wrf, apf, rdf = probe("writefile"), probe("appendfile"), probe("readfile")
    local isf, isd, mkf = probe("isfile"), probe("isfolder"), probe("makefolder")
    local lsf, dlf = probe("listfiles"), probe("delfile")
    local uid = tostring(lp.UserId)
    local accountDir = "kiciafull/accounts/" .. uid
    local dir = "kiciafull/logs"
    if mkf then
        for _, p in ipairs({ "kiciafull", accountDir, dir }) do
            pcall(function() if not (isd and isd(p)) then mkf(p) end end)
        end
    end
    local t0 = tick()
    local path = string.format("%s/session_%s_%s.log", dir, uid, os.date("%Y%m%d_%H%M%S"))
    local statePath = string.format("%s/state_%s.json", dir, uid)
    local reportPath = dir .. "/crash_reports.log"
    local lineCount, maxLines = 0, 4000
    local canWrite = (apf ~= nil) or (wrf ~= nil and rdf ~= nil and isf ~= nil)
    local function append(file, text)
        if apf then pcall(apf, file, text)
        elseif canWrite then
            local old = ""
            pcall(function() if isf(file) then old = rdf(file) end end)
            pcall(wrf, file, old .. text)
        end
    end
    local crumbs = {}
    function K.Crumb(text)
        crumbs[#crumbs + 1] = os.date("%H:%M:%S ") .. string.sub(tostring(text), 1, 160)
        if #crumbs > 16 then table.remove(crumbs, 1) end
    end
    function K.Log(level, msg)
        if level ~= "beat" then K.Crumb(tostring(level) .. ": " .. tostring(msg)) end
        if lineCount >= maxLines or not canWrite then return end
        lineCount += 1
        append(path, string.format("[%s +%6.1fs %-5s] %s\n", os.date("%H:%M:%S"), tick() - t0, tostring(level), tostring(msg)))
    end
    K.LogPath = path
    local swPath = string.gsub(path, "%.log$", "_pcall.log")
    local state = { state = "running", path = path, started = os.time(), beat = os.time(), matches = 1, last = "",
        clock = os.clock(), tpAt = 0, peakMem = 0, maxStall = 0, stallAt = 0, kick = "", disc = "", crumbs = crumbs,
        swallowed = 0 }
    local function saveState()
        state.clock = os.clock()
        state.swallowed = K.Swallowed and K.Swallowed.total or 0
        if wrf then pcall(wrf, statePath, HttpService:JSONEncode(state)) end
    end
    local function guessCause(prev, gap)
        if prev.kick ~= nil and prev.kick ~= "" then
            return "Roblox showed an error prompt first: " .. tostring(prev.kick)
        end
        if prev.disc ~= nil and prev.disc ~= "" then
            return "the connection was closed first: " .. tostring(prev.disc)
        end
        if (tonumber(prev.peakMem) or 0) >= 3000 then
            return string.format("Roblox memory was very high (peak %.0f MB)", tonumber(prev.peakMem))
        end
        if (tonumber(prev.maxStall) or 0) >= 3 then
            return string.format("the game froze for %.1f s shortly before the end", tonumber(prev.maxStall))
        end
        return "no warning of any kind: terminated from outside - anti-cheat, crash, or window closed"
    end
    local prev
    if rdf and isf then
        local ok, data = pcall(function()
            if isf(statePath) then return HttpService:JSONDecode(rdf(statePath)) end
            return nil
        end)
        if ok and type(data) == "table" then prev = data end
    end
    local prevNote = "none"
    if prev then
        local gap = os.time() - (tonumber(prev.beat) or 0)
        local sameProcess = tonumber(prev.clock) ~= nil and os.clock() >= tonumber(prev.clock) - 1
        if prev.state == "teleport" and gap < 300 and sameProcess then
            state.matches = (tonumber(prev.matches) or 1) + 1
            prevNote = string.format("server switch, %d s after the teleport started", os.time() - (tonumber(prev.tpAt) or os.time()))
        elseif prev.state == "clean" or prev.state == "left" then
            prevNote = "previous session ended normally (" .. tostring(prev.state) .. ")"
        elseif prev.path ~= path then
            prevNote = "PREVIOUS SESSION DID NOT END CLEANLY"
            local tail = ""
            pcall(function()
                if isf(prev.path) then
                    local rows = {}
                    for row in string.gmatch(rdf(prev.path), "[^\n]+") do rows[#rows + 1] = row end
                    tail = table.concat(rows, "\n", math.max(1, #rows - 14), #rows)
                end
            end)
            append(reportPath, string.format(
                "=== %s  a session ended without a clean exit\n  likely cause     : %s\n  state at the end : %s\n"
                    .. "  session log      : %s\n  last sign of life: %s (%d s before this start)\n  matches in chain : %s\n"
                    .. "  last stats       : %s\n  peak memory      : %.0f MB | longest freeze in the last minute: %.1f s\n"
                    .. "  errors swallowed by pcall: %s\n  last log lines:\n%s\n\n",
                os.date("%Y-%m-%d %H:%M:%S"), guessCause(prev, gap), tostring(prev.state), tostring(prev.path),
                os.date("%H:%M:%S", tonumber(prev.beat) or 0), gap, tostring(prev.matches), tostring(prev.last),
                tonumber(prev.peakMem) or 0, tonumber(prev.maxStall) or 0, tostring(prev.swallowed), tail))
            prevNote = "PREVIOUS SESSION DID NOT END CLEANLY - likely cause: " .. guessCause(prev, gap)
            warn("[Kicia Full] the previous session did not end cleanly - see " .. reportPath)
        end
    end
    saveState()
    local executor = "?"
    pcall(function() executor = tostring((identifyexecutor or getexecutorname or function() return "?" end)()) end)
    local rbxVersion = "?"
    pcall(function() rbxVersion = version() end)
    K.Log("info", string.format("start version=%s account=%s place=%s job=%s private=%s match=%d executor=%s roblox=%s",
        SCRIPT_VERSION, uid, tostring(game.PlaceId), tostring(game.JobId), tostring(game.PrivateServerId ~= ""),
        state.matches, executor, rbxVersion))
    K.Log("info", "previous: " .. prevNote)
    warn("[Kicia Full] diagnostics log: " .. path)
    if lsf and dlf then
        pcall(function()
            local mine = {}
            for _, f in ipairs(lsf(dir)) do
                local name = tostring(f)
                if string.find(name, "session_" .. uid .. "_", 1, true) then mine[#mine + 1] = name end
            end
            table.sort(mine)
            for i = 1, #mine - 80 do pcall(dlf, mine[i]) end
        end)
    end
    local conns = {}
    local function hook(signal, fn)
        local ok, c = pcall(function() return signal:Connect(fn) end)
        if ok and c then conns[#conns + 1] = c end
    end
    local statsLine
    hook(lp.OnTeleport, function(st, placeId)
        K.Log("tp", string.format("%s place=%s | %s", tostring(st), tostring(placeId), statsLine and statsLine() or ""))
        if st == Enum.TeleportState.Started then
            state.state, state.beat, state.tpAt = "teleport", os.time(), os.time()
            saveState()
        elseif st == Enum.TeleportState.Failed then
            state.state, state.beat = "running", os.time()
            saveState()
        end
    end)
    hook(Players.PlayerRemoving, function(p)
        if p == lp and state.state ~= "teleport" then
            K.Log("info", "local player is leaving")
            state.state, state.beat = "left", os.time()
            saveState()
        end
    end)
    pcall(function()
        game:BindToClose(function()
            if state.state ~= "teleport" then
                K.Log("info", "BindToClose")
                state.state, state.beat = "left", os.time()
                saveState()
            end
        end)
    end)
    hook(GuiService.ErrorMessageChanged, function()
        local ok, msg = pcall(function() return GuiService:GetErrorMessage() end)
        if ok and msg and msg ~= "" then
            local okType, errType = pcall(function() return tostring(GuiService:GetErrorType()) end)
            K.Log("gui", "error prompt: " .. tostring(msg) .. (okType and (" (" .. errType .. ")") or ""))
            state.kick, state.beat = string.sub(tostring(msg), 1, 200), os.time()
            saveState()
        end
    end)
    local seen, logged = {}, 0
    local function noteError(kind, message)
        message = tostring(message)
        local key = string.sub(message, 1, 120)
        seen[key] = (seen[key] or 0) + 1
        if seen[key] <= 3 and logged < 300 then
            logged += 1
            K.Log(kind, string.sub(message, 1, 400))
        end
    end
    hook(game:GetService("LogService").MessageOut, function(message, messageType)
        if messageType == Enum.MessageType.MessageError then noteError("error", message)
        elseif messageType == Enum.MessageType.MessageWarning and string.find(message, "[Kicia", 1, true) then
            noteError("warn", message)
        end
    end)
    local frames, elapsed, worstDt, stallLines = 0, 0, 0, 0
    hook(RunService.Heartbeat, function(dt)
        frames += 1
        elapsed += dt
        if dt > worstDt then worstDt = dt end
        if dt > 0.75 then
            if dt > state.maxStall then state.maxStall, state.stallAt = dt, os.time() end
            if stallLines < 100 then
                stallLines += 1
                K.Log("stall", string.format("frame took %.2f s | %s", dt, statsLine and statsLine() or ""))
            end
        end
    end)
    function statsLine()
        local fps = elapsed > 0 and frames / elapsed or 0
        local mem, inst, ping = -1, -1, -1
        pcall(function() mem = Stats:GetTotalMemoryUsageMb() end)
        pcall(function() inst = Stats.InstanceCount end)
        pcall(function() ping = Stats.Network.ServerStatsItem["Data Ping"]:GetValue() end)
        local luaMb = collectgarbage("count") / 1024
        if mem > state.peakMem then state.peakMem = mem end
        return string.format("fps=%.0f mem=%.0fMB lua=%.0fMB inst=%d ping=%.0fms worst-frame=%.2fs match=%d conns=%d pcall-errors=%d",
            fps, mem, luaMb, inst, ping, worstDt, state.matches, #K.connections, K.Swallowed and K.Swallowed.total or 0)
    end
    local function flushSwallowed(mode)
        local S = K.Swallowed
        if not S then return end
        if #S.new > 0 then
            local rows = {}
            for i, e in ipairs(S.new) do
                rows[#rows + 1] = string.format("[%s] %s  | pcall'd function defined at %s", os.date("%H:%M:%S"), e.msg, e.where)
                if i <= 3 then K.Crumb("pcall: " .. e.msg) end
            end
            S.new = {}
            if S.lines < 1500 then
                S.lines += #rows
                append(swPath, table.concat(rows, "\n") .. "\n")
            end
        end
        local function summary(limit)
            local list = {}
            for _, e in pairs(S.keys) do list[#list + 1] = e end
            table.sort(list, function(a, b) return a.n > b.n end)
            local out = {}
            for i = 1, math.min(limit, #list) do
                out[i] = string.format("  x%d  %s  | %s", list[i].n, list[i].msg, list[i].where)
            end
            return table.concat(out, "\n")
        end
        if mode == "final" then
            append(swPath, string.format("--- final: %d errors swallowed, %d distinct. Most frequent:\n%s\n",
                S.total, S.nkeys, summary(25)))
        elseif mode == "summary" and S.total ~= S.lastSummaryTotal then
            S.lastSummaryTotal = S.total
            K.Log("pcall", string.format("swallowed so far: %d (%d distinct)", S.total, S.nkeys))
        end
    end
    task.spawn(function()
        local tick3 = 0
        while not K.destroyed do
            task.wait(3)
            tick3 += 1
            state.beat = os.time()
            if tick3 % 5 == 0 then
                state.last = statsLine()
                frames, elapsed, worstDt = 0, 0, 0
                K.Log("beat", state.last)
            end
            flushSwallowed(tick3 % 10 == 0 and "summary" or nil)
            if tick3 % 10 == 0 then state.maxStall = 0 end
            saveState()
        end
    end)
    K.onUnload_diag = function()
        flushSwallowed("final")
        for _, c in ipairs(conns) do pcall(function() c:Disconnect() end) end
        K.Log("info", "unload (clean)")
        state.state, state.beat = "clean", os.time()
        saveState()
    end
end

--==========================================================================
--  Trove
--==========================================================================
local Trove = {}
Trove.__index = Trove
function Trove.new() return setmetatable({ _c = {} }, Trove) end
function Trove:add(obj) self._c[#self._c + 1] = obj; return obj end
function Trove:connect(sig, fn)
    local conn = sig:Connect(fn)
    self._c[#self._c + 1] = conn
    return conn
end
function Trove:destroy()
    for i = #self._c, 1, -1 do
        local o = self._c[i]
        if type(o) == "function" then pcall(o)
        elseif type(o) == "table" and o.disconnect then pcall(o.disconnect, o)
        elseif type(o) == "userdata" and o.Disconnect then pcall(o.Disconnect, o) end
    end
    self._c = {}
end
local trove = Trove.new()
K.trove = trove

--==========================================================================
--  Settings
--==========================================================================
local Settings = {
    aimbot = false, aimbot_fov = 70, aimbot_part = "Head",
    aimbot_smooth = 0.4, aimbot_key = Enum.KeyCode.E,
    aimbot_prediction = 0.14, aimbot_auto_pred = false,
    silent = false,
    silent_fov = 200, silent_part = "Head",
    silent_remote_names = {},
    remote_spy = false,
    rage = false, rage_fov = 200,
    trigger = false, trigger_fov = 80,
    speed_enabled = false, speed = 16,
    jump_enabled = false, jump = 50,
    humanize = true,
    fly = false, fly_speed = 60,
    noclip = false, infjump = false,
    esp = false, esp_team = false,
    esp_box = true, esp_name = true, esp_health = true,
    esp_distance = true, esp_tracer = false,
    esp_color = Color3.fromRGB(255, 60, 60),
    anti_afk = false,
    anti_kick = false,
    cloak = false,
    ac_bypass = false,
}

--==========================================================================
--  Hidden container
--==========================================================================
local function pickParent()
    if gethui_ then
        local ok, h = pcall(gethui_)
        if ok and h then return h end
    end
    local pg = lp:FindFirstChild("PlayerGui")
    if pg then return pg end
    return game:GetService("CoreGui")
end

local hidden = Instance.new("Folder")
hidden.Name = "FX_" .. tostring(math.random(100000, 999999))
local hidden_ok = pcall(function() hidden.Parent = pickParent() end)
if not hidden_ok then
    hidden.Parent = lp:FindFirstChild("PlayerGui") or game:GetService("CoreGui")
end
K._cloak[hidden] = true
trove:add(function() if hidden then hidden:Destroy() end end)

--==========================================================================
--  Target selection + ping-based prediction
--==========================================================================
local function get_closest(fov, part)
    local best, best_dist = nil, fov or math.huge
    local mouse = UserInputService:GetMouseLocation()
    local cam = workspace.CurrentCamera
    if not cam then return nil end
    for _, plr in ipairs(Players:GetPlayers()) do
        if plr ~= lp and plr.Character then
            local hum = plr.Character:FindFirstChildOfClass("Humanoid")
            local root = plr.Character:FindFirstChild(part or "Head")
            if hum and hum.Health > 0 and root then
                local sp, on = cam:WorldToViewportPoint(root.Position)
                if on then
                    local d = (Vector2.new(sp.X, sp.Y) - mouse).Magnitude
                    if d < best_dist then best, best_dist = plr, d end
                end
            end
        end
    end
    return best
end

local function get_part(plr, part)
    if not plr or not plr.Character then return nil end
    return plr.Character:FindFirstChild(part or "Head")
end

local function get_ping()
    local ping = 0
    pcall(function() ping = Stats.Network.ServerStatsItem["Data Ping"]:GetValue() end)
    return ping or 0
end

local function prediction_for_ping(ping)
    if ping < 10 then return 0.1099
    elseif ping < 20 then return 0.10294
    elseif ping < 30 then return 0.12
    elseif ping < 40 then return 0.125
    elseif ping < 50 then return 0.1322
    elseif ping < 60 then return 0.1325
    elseif ping < 70 then return 0.141123
    elseif ping < 80 then return 0.141
    elseif ping < 90 then return 0.142
    elseif ping < 100 then return 0.1378
    elseif ping < 110 then return 0.1459
    elseif ping < 120 then return 0.14683943
    elseif ping < 130 then return 0.15175864
    elseif ping < 140 then return 0.15873582
    elseif ping < 150 then return 0.15873582
    elseif ping < 160 then return 0.161
    elseif ping < 170 then return 0.162
    elseif ping < 180 then return 0.165
    elseif ping < 190 then return 0.172
    elseif ping < 200 then return 0.173
    elseif ping < 210 then return 0.175
    elseif ping < 220 then return 0.175232432
    elseif ping < 230 then return 0.1876
    elseif ping < 240 then return 0.23
    elseif ping < 250 then return 0.22
    elseif ping < 260 then return 0.24
    elseif ping < 270 then return 0.21
    elseif ping < 280 then return 0.2
    elseif ping < 290 then return 0.2
    elseif ping < 300 then return 0.26
    else return 0.13 end
end

local function predicted_position(part, prediction)
    if not part then return Vector3.zero end
    return part.Position + part.Velocity * prediction
end

--==========================================================================
--  AC bypass — Onyx pattern, toggle default off
--==========================================================================
local function install_ac_bypass()
    if K._ac_bypass_on then return end
    K._ac_bypass_on = true
    if not K._old_setmetatable then
        local smt = probe("setmetatable")
        if smt then
            K._old_setmetatable = smt
            local ok = pcall(hookfunction_, smt, nc(function(tbl, mt)
                if mt and typeof(mt) == "table" and rawget(mt, "__mode") == "kv" then
                    local tr = debug.traceback()
                    if tr:find("MiscellaneousController") then
                        return K._old_setmetatable({1,2,3}, {})
                    end
                end
                return K._old_setmetatable(tbl, mt)
            end))
            if not ok then K._old_setmetatable = nil end
        end
    end
    task.spawn(function()
        pcall(function()
            local function proc(o)
                pcall(function()
                    if o:IsA("LocalScript") or o:IsA("ModuleScript") then
                        local s, nm = pcall(function() return o.Name:lower() end)
                        if not s or not nm then return end
                        local tags = {"Ban","Kick","Moderation"}
                        for i = 1, #tags do
                            if nm:find(tags[i]) then
                                pcall(function() o.Disabled = true end)
                                break
                            end
                        end
                    end
                end)
            end
            local desc = game:GetDescendants()
            for i = 1, #desc do proc(desc[i]) end
            local c = game.DescendantAdded:Connect(proc)
            K._ac_conns[#K._ac_conns + 1] = c
        end)
        pcall(function()
            local nc = game:GetService("NetworkClient")
            if nc then
                local c = nc.ChildAdded:Connect(function(ch)
                    pcall(function()
                        local ok, n = pcall(function() return ch.Name:lower() end)
                        if ok and n and (n:find("anticheat") or n:find("detection")) then
                            pcall(function() ch:Destroy() end)
                        end
                    end)
                end)
                K._ac_conns[#K._ac_conns + 1] = c
            end
        end)
        pcall(function()
            local c = RunService.RenderStepped:Connect(function()
                pcall(function()
                    local cg = game:GetService("CoreGui")
                    local rg = cg:FindFirstChild("RobloxGui")
                    if rg then
                        local ep = rg:FindFirstChild("ErrorPrompt")
                        if ep and ep:IsA("GuiObject") then ep.Visible = false end
                    end
                    local pg = cg:FindFirstChild("RobloxPromptGui")
                    if pg and pg:IsA("GuiObject") then pg.Visible = false end
                end)
            end)
            K._ac_conns[#K._ac_conns + 1] = c
        end)
    end)
end

local function uninstall_ac_bypass()
    K._ac_bypass_on = false
    for _, c in ipairs(K._ac_conns) do pcall(function() c:Disconnect() end) end
    K._ac_conns = {}
end

--==========================================================================
--  Lazy Cloak Installers
--==========================================================================
local function install_gc_gti_cloak()
    if not K._old_getgc and getgc_ and hookfunction_ then
        K._old_getgc = getgc_
        hookfunction_(getgc_, nc(function(...)
            local list = getgc_(...)
            local out = {}
            for i = 1, #list do
                if not K._cloak[list[i]] then out[#out + 1] = list[i] end
            end
            return out
        end))
    end
    if not K._old_gti and getthreadidentity_ and setthreadidentity_ and hookfunction_ then
        K._old_gti = getthreadidentity_
        hookfunction_(getthreadidentity_, nc(function()
            if K._in_identity then return getthreadidentity_() end
            return 2
        end))
    end
end

local function install_namecall_hook()
    if K._our_namecall then return end
    if not (getrawmetatable_ and setreadonly_ and getnamecallmethod_) then return end
    local mt = getrawmetatable_(game)
    if not (mt and mt.__namecall) then return end
    K._old_namecall = mt.__namecall
    local old_nc = clonefn(mt.__namecall)
    local our_hook = nc(function(self, ...)
        local m = getnamecallmethod_()
        if m == "Kick" and Settings.anti_kick then return end
        if m == "FireServer" and typeof(self) == "Instance"
            and (self.ClassName == "RemoteEvent"
                or self.ClassName == "UnreliableRemoteEvent") then
            local args, n = { ... }, select("#", ...)
            if Settings.remote_spy then
                local parts = {}
                for i = 1, math.min(n, 6) do
                    local v = args[i]
                    if typeof(v) == "Vector3" then
                        parts[i] = string.format("V3(%.1f,%.1f,%.1f)", v.X, v.Y, v.Z)
                    else
                        parts[i] = typeof(v)
                    end
                end
                print(string.format("[RSPY] %s | %s | argc=%d | %s",
                    self.ClassName, self:GetFullName(), n, table.concat(parts, ",")))
            end
            if silent_target_part then
                local nm = self.Name:lower()
                for _, w in ipairs(Settings.silent_remote_names) do
                    if nm == w.name:lower() then
                        local idx = w.vector_index or 1
                        if idx <= n and typeof(args[idx]) == "Vector3" then
                            args[idx] = silent_target_part.Position
                            return old_nc(self, table.unpack(args, 1, n))
                        end
                        return old_nc(self, ...)
                    end
                end
            end
        end
        return old_nc(self, ...)
    end)
    local okset = pcall(setreadonly_, mt, false)
    mt.__namecall = our_hook
    if okset then pcall(setreadonly_, mt, true) end
    K._our_namecall = our_hook
end

local function uninstall_namecall_hook()
    if not (K._old_namecall and getrawmetatable_ and setreadonly_) then return end
    local ok, mt = pcall(getrawmetatable_, game)
    if ok and mt then
        pcall(setreadonly_, mt, false)
        mt.__namecall = K._old_namecall
        pcall(setreadonly_, mt, true)
    end
    K._our_namecall = nil
end

local function refresh_namecall_state()
    local need = Settings.anti_kick or Settings.remote_spy or Settings.silent
    if need then install_namecall_hook() else uninstall_namecall_hook() end
end

--==========================================================================
--  ESP (Lazy GUI)
--==========================================================================
local Esp = { boxes = {}, names = {}, healths = {}, distances = {}, tracers = {}, gui = nil }

local function create_esp_gui()
    if Esp.gui and Esp.gui.Parent then return end
    local gui = Instance.new("ScreenGui")
    gui.Name = "OV_" .. tostring(math.random(1000, 9999))
    gui.ResetOnSpawn = false
    gui.Parent = hidden
    K._cloak[gui] = true
    Esp.gui = gui
end

local function remove_esp_for(plr)
    for _, t in pairs({ Esp.boxes, Esp.names, Esp.healths, Esp.distances, Esp.tracers }) do
        if t[plr] then t[plr]:Destroy(); t[plr] = nil end
    end
end

local function destroy_esp_gui()
    for plr in pairs(Esp.boxes) do remove_esp_for(plr) end
    if Esp.gui then
        Esp.gui:Destroy()
        Esp.gui = nil
    end
end

local function create_esp_for(plr)
    if Esp.boxes[plr] then return end
    create_esp_gui()
    local gui = Esp.gui
    local box = Instance.new("Frame")
    box.BackgroundTransparency = 1; box.BorderSizePixel = 0; box.Parent = gui
    local stroke = Instance.new("UIStroke")
    stroke.Color = Settings.esp_color; stroke.Thickness = 1; stroke.Parent = box
    Esp.boxes[plr] = box

    local name = Instance.new("TextLabel")
    name.BackgroundTransparency = 1; name.TextColor3 = Color3.fromRGB(255,255,255)
    name.Font = Enum.Font.GothamMedium; name.TextSize = 12; name.Parent = gui
    Esp.names[plr] = name

    local health = Instance.new("Frame")
    health.BackgroundColor3 = Color3.fromRGB(0,255,0); health.BorderSizePixel = 0; health.Parent = gui
    Esp.healths[plr] = health

    local dist = Instance.new("TextLabel")
    dist.BackgroundTransparency = 1; dist.TextColor3 = Color3.fromRGB(200,200,200)
    dist.Font = Enum.Font.GothamMedium; dist.TextSize = 10; dist.Parent = gui
    Esp.distances[plr] = dist

    local tracer = Instance.new("Frame")
    tracer.BackgroundColor3 = Settings.esp_color; tracer.BorderSizePixel = 0
    tracer.AnchorPoint = Vector2.new(0.5, 0); tracer.Parent = gui
    Esp.tracers[plr] = tracer
end

local function update_esp()
    if not Settings.esp then
        if Esp.gui then destroy_esp_gui() end
        return
    end
    create_esp_gui()
    local cam = workspace.CurrentCamera
    if not cam then return end
    for _, plr in ipairs(Players:GetPlayers()) do
        if plr ~= lp and plr.Character then
            local hum = plr.Character:FindFirstChildOfClass("Humanoid")
            local root = plr.Character:FindFirstChild("HumanoidRootPart")
            local head = plr.Character:FindFirstChild("Head")
            if hum and hum.Health > 0 and root and head then
                local is_team = plr.Team == lp.Team and lp.Team ~= nil
                if Settings.esp_team or not is_team then
                    create_esp_for(plr)
                    local pos, on = cam:WorldToViewportPoint(root.Position)
                    if on then
                        local top = cam:WorldToViewportPoint(head.Position + Vector3.new(0, 0.5, 0))
                        local bottom = cam:WorldToViewportPoint(root.Position - Vector3.new(0, 3, 0))
                        local h = math.abs(top.Y - bottom.Y)
                        local w = h * 0.55
                        Esp.boxes[plr].Size = UDim2.fromOffset(w, h)
                        Esp.boxes[plr].Position = UDim2.fromOffset(pos.X - w / 2, top.Y)
                        Esp.boxes[plr].Visible = Settings.esp_box
                        Esp.names[plr].Text = plr.Name
                        Esp.names[plr].Size = UDim2.fromOffset(w + 40, 14)
                        Esp.names[plr].Position = UDim2.fromOffset(pos.X - (w + 40) / 2, top.Y - 16)
                        Esp.names[plr].Visible = Settings.esp_name
                        local hp = Esp.healths[plr]
                        hp.Size = UDim2.fromOffset(3, h * (hum.Health / hum.MaxHealth))
                        hp.Position = UDim2.fromOffset(pos.X - w / 2 - 6, top.Y + h - hp.Size.Y.Offset)
                        hp.Visible = Settings.esp_health
                        hp.BackgroundColor3 = Color3.fromRGB(255, 255 - 255 * (hum.Health / hum.MaxHealth), 0)
                        Esp.distances[plr].Text = string.format("%d studs",
                            math.floor((cam.CFrame.Position - root.Position).Magnitude))
                        Esp.distances[plr].Size = UDim2.fromOffset(w + 40, 12)
                        Esp.distances[plr].Position = UDim2.fromOffset(pos.X - (w + 40) / 2, top.Y + h + 2)
                        Esp.distances[plr].Visible = Settings.esp_distance
                        local tr = Esp.tracers[plr]
                        local vp = cam.ViewportSize
                        local from = Vector2.new(vp.X / 2, vp.Y)
                        local to = Vector2.new(pos.X, top.Y + h / 2)
                        local dir = (to - from)
                        tr.Size = UDim2.fromOffset(1, dir.Magnitude)
                        tr.Position = UDim2.fromOffset(from.X, from.Y)
                        tr.Rotation = math.deg(math.atan2(dir.Y, dir.X)) - 90
                        tr.Visible = Settings.esp_tracer
                    else
                        for _, t in pairs({ Esp.boxes, Esp.names, Esp.healths, Esp.distances, Esp.tracers }) do
                            if t[plr] then t[plr].Visible = false end
                        end
                    end
                else
                    remove_esp_for(plr)
                end
            else
                remove_esp_for(plr)
            end
        end
    end
end

--==========================================================================
--  Aim state + unified render loop
--==========================================================================
local aim = { target = nil, t = 0 }
local function easeInOut(x) return x * x * (3 - 2 * x) end
local silent_target_part = nil
local trigger_last = 0
local rage_last = 0

trove:connect(RunService.RenderStepped, function(dt)
    if not (Settings.esp or Settings.silent or Settings.aimbot
        or Settings.rage or Settings.trigger) then return end
    dt = dt or 0.016
    update_esp()

    silent_target_part = nil
    if Settings.silent then
        local t = get_closest(Settings.silent_fov, Settings.silent_part)
        if t then silent_target_part = get_part(t, Settings.silent_part) end
    end

    if Settings.aimbot and UserInputService:IsKeyDown(Settings.aimbot_key) then
        local t = get_closest(Settings.aimbot_fov, Settings.aimbot_part)
        local part = t and get_part(t, Settings.aimbot_part)
        if part then
            if t ~= aim.target then aim.target = t; aim.t = 0 end
            aim.t = math.min(aim.t + dt, 0.5)
            local alpha = Settings.aimbot_smooth * easeInOut(aim.t / 0.5)
            if alpha < 0.02 then alpha = 0.02 end
            local jitter = Vector3.new(
                (math.random() - 0.5) * 0.1,
                (math.random() - 0.5) * 0.1,
                (math.random() - 0.5) * 0.1)
            local cam = workspace.CurrentCamera
            if cam then
                local pred = Settings.aimbot_auto_pred and prediction_for_ping(get_ping())
                    or Settings.aimbot_prediction or 0.14
                local target_pos = predicted_position(part, pred) + jitter
                cam.CFrame = cam.CFrame:Lerp(
                    CFrame.lookAt(cam.CFrame.Position, target_pos), alpha)
            end
        end
    else
        aim.target = nil; aim.t = 0
    end

    if Settings.rage or Settings.trigger then
        local now = os.clock()
        local min_delay = Settings.rage and 0.12 or 0.2
        if now - math.max(rage_last, trigger_last) >= min_delay then
            local fov = Settings.rage and Settings.rage_fov or Settings.trigger_fov
            local t = get_closest(fov, "Head")
            if t then
                if Settings.rage then rage_last = now else trigger_last = now end
                local vim = game:GetService("VirtualInputManager")
                if vim then
                    vim:SendMouseButtonEvent(0, 0, 0, true, game, 1)
                    task.delay(0.045, function()
                        if not K.destroyed then
                            vim:SendMouseButtonEvent(0, 0, 0, false, game, 1)
                        end
                    end)
                end
            end
        end
    end
end)
--==========================================================================
--  Movement + property spoof
--==========================================================================
local fly_body_vel = nil
local spoof = { installed = false, hum = nil, ws = 16, jp = 50, hh = 2 }
local mv = { sw = 0, sn = 0.6, jw = 0, jn = 0.6, spd_written = nil, jmp_written = nil }

local function install_spoof_hook()
    if spoof.installed then return end
    if not (getrawmetatable_ and setreadonly_) then return end
    local ok, mt = pcall(getrawmetatable_, game)
    if not (ok and mt and mt.__index) then return end
    local old_index = clonefn(mt.__index)
    K._old_index = old_index
    local okset = pcall(setreadonly_, mt, false)
    local our_idx = nc(function(self, k)
        if spoof.hum == self then
            if k == "WalkSpeed" then return spoof.ws end
            if k == "JumpPower" then return spoof.jp end
            if k == "HipHeight" then return spoof.hh end
        end
        return old_index(self, k)
    end)
    mt.__index = our_idx
    if okset then pcall(setreadonly_, mt, true) end
    K._spoof_hook = our_idx
    spoof.installed = true
end

local function uninstall_spoof_hook()
    if not (spoof.installed and K._old_index and getrawmetatable_ and setreadonly_) then return end
    local ok, mt = pcall(getrawmetatable_, game)
    if ok and mt then
        pcall(setreadonly_, mt, false)
        mt.__index = K._old_index
        pcall(setreadonly_, mt, true)
    end
    K._old_index = nil
    K._spoof_hook = nil
    spoof.installed = false
end

local function restore_spoof()
    if spoof.hum and spoof.hum.Parent then
        pcall(function()
            spoof.hum.WalkSpeed = spoof.ws
            spoof.hum.JumpPower = spoof.jp
            spoof.hum.HipHeight = spoof.hh
        end)
    end
    spoof.hum = nil
    mv.spd_written = nil
    mv.jmp_written = nil
end

local function update_movement()
    if not (Settings.speed_enabled or Settings.jump_enabled
        or Settings.fly or Settings.noclip) then
        if fly_body_vel then
            fly_body_vel:Destroy()
            fly_body_vel = nil
        end
        return
    end
    local char = lp.Character
    if not char then return end
    local hum = char:FindFirstChildOfClass("Humanoid")
    local root = char:FindFirstChild("HumanoidRootPart")
    if hum then
        local now = os.clock()
        if (Settings.speed_enabled or Settings.jump_enabled) and spoof.hum ~= hum then
            restore_spoof()
            spoof.hum = hum
            spoof.ws = hum.WalkSpeed
            spoof.jp = hum.JumpPower
            spoof.hh = hum.HipHeight
            mv.sw = now; mv.sn = 0.4 + math.random() * 0.5
            mv.jw = now; mv.jn = 0.4 + math.random() * 0.5
            install_spoof_hook()
        end
        if Settings.speed_enabled then
            if Settings.humanize then
                if now - mv.sw >= mv.sn then
                    mv.sw = now; mv.sn = 0.4 + math.random() * 0.5
                    local v = Settings.speed * (1 + (math.random() - 0.5) * 0.3)
                    v = math.clamp(v, 16, 30)
                    pcall(function() hum.WalkSpeed = v end)
                    mv.spd_written = v
                end
            else
                if mv.spd_written ~= Settings.speed then
                    pcall(function() hum.WalkSpeed = Settings.speed end)
                    mv.spd_written = Settings.speed
                end
            end
        end
        if Settings.jump_enabled then
            if Settings.humanize then
                if now - mv.jw >= mv.jn then
                    mv.jw = now; mv.jn = 0.4 + math.random() * 0.5
                    local v = Settings.jump * (1 + (math.random() - 0.5) * 0.3)
                    pcall(function() hum.JumpPower = v end)
                    mv.jmp_written = v
                end
            else
                if mv.jmp_written ~= Settings.jump then
                    pcall(function() hum.JumpPower = Settings.jump end)
                    mv.jmp_written = Settings.jump
                end
            end
        end
        if not Settings.speed_enabled and not Settings.jump_enabled and spoof.hum then
            restore_spoof()
            uninstall_spoof_hook()
        end
    end
    if root then
        if Settings.noclip then
            for _, p in ipairs(char:GetDescendants()) do
                if p:IsA("BasePart") then p.CanCollide = false end
            end
        end
        if Settings.fly then
            if not fly_body_vel then
                fly_body_vel = Instance.new("BodyVelocity")
                fly_body_vel.MaxForce = Vector3.new(1e5, 1e5, 1e5)
                fly_body_vel.Parent = root
            end
            local cam = workspace.CurrentCamera
            local dir = Vector3.zero
            if UserInputService:IsKeyDown(Enum.KeyCode.W) then dir += cam.CFrame.LookVector end
            if UserInputService:IsKeyDown(Enum.KeyCode.S) then dir -= cam.CFrame.LookVector end
            if UserInputService:IsKeyDown(Enum.KeyCode.A) then dir -= cam.CFrame.RightVector end
            if UserInputService:IsKeyDown(Enum.KeyCode.D) then dir += cam.CFrame.RightVector end
            if UserInputService:IsKeyDown(Enum.KeyCode.Space) then dir += Vector3.new(0, 1, 0) end
            if UserInputService:IsKeyDown(Enum.KeyCode.LeftControl) then dir -= Vector3.new(0, 1, 0) end
            fly_body_vel.Velocity = dir.Magnitude > 0
                and dir.Unit * Settings.fly_speed or Vector3.zero
        elseif fly_body_vel then
            fly_body_vel:Destroy(); fly_body_vel = nil
        end
    end
end
trove:connect(RunService.Heartbeat, update_movement)

trove:connect(UserInputService.JumpRequest, function()
    if Settings.infjump and lp.Character then
        local hum = lp.Character:FindFirstChildOfClass("Humanoid")
        if hum then hum:ChangeState(Enum.HumanoidStateType.Jumping) end
    end
end)

--==========================================================================
--  Cosmetics / skin changer
--==========================================================================
local Cosmetics = { list = {}, byName = {}, container = nil }

local function pathHasKeyword(full)
    local p = full:lower()
    return p:find("cosmetic", 1, true) or p:find("skin", 1, true)
        or p:find("camo", 1, true) or p:find("charm", 1, true)
        or p:find("finish", 1, true) or p:find("pattern", 1, true)
end

local function looksLikeCosmetic(inst)
    if not inst then return false end
    if not pathHasKeyword(inst:GetFullName()) then return false end
    if inst:IsA("MeshPart") or inst:IsA("SpecialMesh") then
        return inst.MeshId ~= "" or inst.TextureId ~= ""
    end
    if inst:IsA("Decal") or inst:IsA("Texture") then
        return inst.Texture ~= ""
    end
    return false
end

local function captureCosmetic(inst)
    if not looksLikeCosmetic(inst) then return end
    local entry = {
        name = inst.Name, class = inst.ClassName,
        meshId = inst:IsA("MeshPart") and inst.MeshId or nil,
        textureId = (inst:IsA("MeshPart") or inst:IsA("Decal") or inst:IsA("Texture"))
            and (inst.TextureId or inst.Texture) or nil,
        specialMeshId = inst:IsA("SpecialMesh") and inst.MeshId or nil,
        specialTextureId = inst:IsA("SpecialMesh") and inst.TextureId or nil,
        color = (inst:IsA("BasePart") or inst:IsA("MeshPart")) and inst.Color or nil,
        material = (inst:IsA("BasePart") or inst:IsA("MeshPart")) and inst.Material or nil,
        ref = inst,
    }
    if #Cosmetics.list < 400 and not Cosmetics.byName[entry.name] then
        Cosmetics.list[#Cosmetics.list + 1] = entry
        Cosmetics.byName[entry.name] = entry
    end
end

local function scanCosmetics()
    Cosmetics.list, Cosmetics.byName = {}, {}
    local order = {}
    if Cosmetics.container then order[#order + 1] = Cosmetics.container end
    for _, c in ipairs({ ReplicatedStorage, workspace, ReplicatedFirst,
            lp:FindFirstChild("PlayerGui") }) do
        if c and c ~= Cosmetics.container then order[#order + 1] = c end
    end
    for _, root_container in ipairs(order) do
        local ok = pcall(function()
            for _, child in ipairs(root_container:GetDescendants()) do
                captureCosmetic(child)
            end
        end)
        if ok and #Cosmetics.list > 0 then
            Cosmetics.container = root_container
            return
        end
    end
end

local SkinState = { active = nil, lastTool = nil, originals = setmetatable({}, { __mode = "k" }) }

local function getWeaponParts(tool)
    local parts = {}
    if not tool or not tool:IsA("Tool") then return parts end
    for _, d in ipairs(tool:GetDescendants()) do
        if d:IsA("MeshPart") or d:IsA("SpecialMesh") or d:IsA("Decal") or d:IsA("Texture") then
            parts[#parts + 1] = d
        end
    end
    return parts
end

local function snapshotPart(p)
    if SkinState.originals[p] then return end
    SkinState.originals[p] = {
        meshId = p:IsA("MeshPart") and p.MeshId or (p:IsA("SpecialMesh") and p.MeshId or nil),
        textureId = p:IsA("MeshPart") and p.TextureId
            or (p:IsA("SpecialMesh") and p.TextureId
            or (p:IsA("Decal") and p.Texture
            or (p:IsA("Texture") and p.Texture or nil))),
        color = (p:IsA("BasePart") or p:IsA("MeshPart")) and p.Color or nil,
        material = (p:IsA("BasePart") or p:IsA("MeshPart")) and p.Material or nil,
    }
end

local function restorePart(p)
    local o = SkinState.originals[p]
    if not o then return end
    if o.meshId then pcall(function() p.MeshId = o.meshId end) end
    if o.textureId then
        if p:IsA("MeshPart") or p:IsA("SpecialMesh") then pcall(function() p.TextureId = o.textureId end)
        elseif p:IsA("Decal") or p:IsA("Texture") then pcall(function() p.Texture = o.textureId end) end
    end
    if o.color then pcall(function() p.Color = o.color end) end
    if o.material then pcall(function() p.Material = o.material end) end
    SkinState.originals[p] = nil
end

local function applySkinToTool(tool, entry)
    if not tool or not entry then return end
    for _, p in ipairs(getWeaponParts(tool)) do
        snapshotPart(p)
        if entry.textureId then
            if p:IsA("MeshPart") or p:IsA("SpecialMesh") then pcall(function() p.TextureId = entry.textureId end)
            elseif p:IsA("Decal") or p:IsA("Texture") then pcall(function() p.Texture = entry.textureId end) end
        end
        if p:IsA("SpecialMesh") then
            if entry.specialMeshId then pcall(function() p.MeshId = entry.specialMeshId end) end
            if entry.specialTextureId then pcall(function() p.TextureId = entry.specialTextureId end) end
        elseif entry.meshId and p:IsA("MeshPart") then
            pcall(function() p.MeshId = entry.meshId end)
        end
        if entry.color and p:IsA("BasePart") then pcall(function() p.Color = entry.color end) end
        if entry.material and p:IsA("BasePart") then pcall(function() p.Material = entry.material end) end
    end
end

local function revertAll()
    for p in pairs(SkinState.originals) do restorePart(p) end
    SkinState.originals = setmetatable({}, { __mode = "k" })
end

local function watchTool(tool)
    if not tool or not tool:IsA("Tool") then return end
    SkinState.lastTool = tool
    if SkinState.active then
        task.defer(function() applySkinToTool(tool, SkinState.active) end)
    end
end

local function hookContainer(container)
    if not container then return end
    trove:connect(container.ChildAdded, function(child)
        if child:IsA("Tool") then watchTool(child) end
    end)
    for _, c in ipairs(container:GetChildren()) do
        if c:IsA("Tool") then watchTool(c) end
    end
end

hookContainer(lp:FindFirstChild("Backpack"))
if lp.Character then hookContainer(lp.Character) end
trove:connect(lp.CharacterAdded, function()
    if lp.Character then hookContainer(lp.Character) end
    if lp:FindFirstChild("Backpack") then hookContainer(lp.Backpack) end
end)

function K.setSkin(entry)
    SkinState.active = entry
    if SkinState.lastTool then applySkinToTool(SkinState.lastTool, entry) end
    for _, c in ipairs((lp.Backpack and lp.Backpack:GetChildren()) or {}) do
        if c:IsA("Tool") then applySkinToTool(c, entry) end
    end
    if lp.Character then
        for _, c in ipairs(lp.Character:GetChildren()) do
            if c:IsA("Tool") then applySkinToTool(c, entry) end
        end
    end
end

function K.clearSkin()
    revertAll()
    SkinState.active = nil
end

--==========================================================================
--  Watchdog — only runs while hooks are actually installed
--==========================================================================
task.spawn(function()
    while not K.destroyed do
        task.wait(5)
        if K.destroyed then break end
        if not K._our_namecall and not spoof.installed then continue end
        if getrawmetatable_ and setreadonly_ then
            local ok, mt = pcall(getrawmetatable_, game)
            if ok and mt then
                if K._our_namecall and mt.__namecall ~= K._our_namecall then
                    local okset = pcall(setreadonly_, mt, false)
                    mt.__namecall = K._our_namecall
                    if okset then pcall(setreadonly_, mt, true) end
                end
                if spoof.installed and K._spoof_hook and mt.__index ~= K._spoof_hook then
                    local okset = pcall(setreadonly_, mt, false)
                    mt.__index = K._spoof_hook
                    if okset then pcall(setreadonly_, mt, true) end
                end
            end
        end
    end
end)

--==========================================================================
--  Connection audit — on demand only
--==========================================================================
function K.audit_connections()
    if not getconnections_ then
        print("[Audit] getconnections unavailable in this executor")
        return
    end
    print("[Audit] hot-signal listeners:")
    local signals = {
        { "RunService.Heartbeat", RunService.Heartbeat },
        { "RunService.RenderStepped", RunService.RenderStepped },
        { "RunService.Stepped", RunService.Stepped },
        { "LocalPlayer.CharacterAdded", lp.CharacterAdded },
    }
    for _, sig in ipairs(signals) do
        print("== " .. sig[1])
        local ok, conns = pcall(getconnections_, sig[2])
        if ok and conns then
            for _, c in ipairs(conns) do
                local src = "?"
                if c.Function then
                    local oksrc = pcall(function()
                        src = tostring(debug.info(c.Function, "s"))
                            .. ":" .. tostring(debug.info(c.Function, "l"))
                    end)
                    if not oksrc then src = "no-debug-info" end
                end
                print(string.format("   enabled=%s %s", tostring(c.Enabled), src))
            end
        end
    end
end
--==========================================================================
--  Ember UI — dashboard
--==========================================================================
local playerGui = game:GetService("Players").LocalPlayer:WaitForChild("PlayerGui")
local input = game:GetService("UserInputService")
local tween = game:GetService("TweenService")

local old = playerGui:FindFirstChild("EmberUI")
if old then old:Destroy() end

local function create(class, parent, properties)
    local o = Instance.new(class)
    for k,v in pairs(properties) do o[k] = v end
    o.Parent = parent
    return o
end
local px = UDim2.fromOffset
local hex = Color3.fromHex
local bg, rail, card, dark = hex("1B1614"), hex("151110"), hex("1D1715"), hex("120F0E")
local amber, gold, white, muted = hex("F2A23A"), hex("FFBA5C"), hex("F8F4F0"), hex("AFA39A")
local line, selected, inactive = hex("403632"), hex("392718"), hex("393332")
local gui = create("ScreenGui",playerGui,{Name="EmberUI",ResetOnSpawn=false,DisplayOrder=12,
    ZIndexBehavior=Enum.ZIndexBehavior.Sibling})
local function box(parent,x,y,w,h,color,radius,clickable)
    local f = create(clickable and "TextButton" or "Frame",parent,{
        Size=px(w,h),Position=px(x,y),BackgroundColor3=color or bg,
        BackgroundTransparency=color and 0 or 1,BorderSizePixel=0})
    if clickable then f.Text="" f.AutoButtonColor=false end
    if radius then create("UICorner",f,{CornerRadius=UDim.new(0,radius)}) end
    return f
end
local function outline(f)
    create("UIStroke",f,{Color=line,Thickness=1,ApplyStrokeMode=Enum.ApplyStrokeMode.Border})
    return f
end
local function label(parent,x,y,w,h,str,size,color,bold,center)
    return create("TextLabel",parent,{Size=px(w,h),Position=px(x,y),BackgroundTransparency=1,
        Text=str,TextSize=size,TextColor3=color or white,Font=bold and Enum.Font.GothamBold or Enum.Font.GothamMedium,
        TextXAlignment=center and Enum.TextXAlignment.Center or Enum.TextXAlignment.Left})
end
local function animate(obj,props)
    tween:Create(obj,TweenInfo.new(.15,Enum.EasingStyle.Quad,Enum.EasingDirection.Out),props):Play()
end
local bounds=box(gui,0,0,0,0)
bounds.Size=UDim2.fromScale(1,1)
local root=outline(box(bounds,0,0,900,600,bg,14))
root.AnchorPoint=Vector2.new(.5,.5)
root.Position=UDim2.fromScale(.5,.5)
local scale=create("UIScale",root,{Scale=1})
local function fit()
    local s=bounds.AbsoluteSize
    scale.Scale=math.clamp(math.min((s.X-20)/900,(s.Y-20)/600),.01,1)
    root.Position=UDim2.fromScale(.5,.5)
end
bounds:GetPropertyChangedSignal("AbsoluteSize"):Connect(fit)
fit()
local sidebar=box(root,0,0,88,600,rail,14)
box(root,88,0,1,600,line)
box(root,0,72,900,1,line)
for i=0,39 do
    local y=2+(i+.5)/2
    local outer=math.round(14*math.min((y-2)/10.5,(22-y)/9.5))
    local inner=math.max(0,math.round(7.2*math.min((y-6.8)/5.5,(17.4-y)/5.1)))
    local c=gold:Lerp(hex("C2741F"),i/39)
    box(sidebar,44-outer,16+i,outer-inner,1,c)
    box(sidebar,44+inner,16+i,outer-inner,1,c)
end
local header=box(root,90,0,692,72,nil,nil,true)
label(header,20,6,90,34,"Ember",24,white,true)
box(header,111,13,1,22,line)
local heading=label(header,128,6,390,34,"",22)
local subtitle=label(header,20,40,610,22,"",13,muted)
local unload=outline(box(root,798,18,84,34,rail,8,true))
label(unload,0,0,84,34,"Unload",14,white,false,true)
unload.Activated:Connect(function() gui:Destroy() end)
local tabs=box(root,108,82,774,48)
local contents=box(root,108,140,774,448)
local drag, popup
local function closeMenu()
    if popup then popup:Destroy() popup=nil end
end
local function beginDrag(obj,fn)
    obj.Input
    Began:Connect(function(e)
        local touch=e.UserInputType==Enum.UserInputType.Touch
        if touch or e.UserInputType==Enum.UserInputType.MouseButton1 then
            closeMenu()
            local start=e.Position
            drag={touch=touch and e or nil,apply=function(p) fn(p,start) end}
            drag.apply(start)
        end
    end)
end
local origin
beginDrag(header,function(p,start)
    if drag.origin==nil then drag.origin=root.AbsolutePosition+root.AbsoluteSize/2 end
    origin=drag.origin
    local half=root.AbsoluteSize/2
    local size=bounds.AbsoluteSize
    root.Position=px(math.clamp(origin.X+p.X-start.X,half.X,math.max(half.X,size.X-half.X)),
        math.clamp(origin.Y+p.Y-start.Y,half.Y,math.max(half.Y,size.Y-half.Y)))
end)
local connections={}
local function listen(event,callback)
    table.insert(connections,event:Connect(callback))
end
listen(input.InputChanged,function(e)
    if drag and (drag.touch==e or (not drag.touch and e.UserInputType==Enum.UserInputType.MouseMovement)) then
        drag.apply(e.Position)
    end
end)
listen(input.InputEnded,function(e)
    if drag and (drag.touch==e or (not drag.touch and e.UserInputType==Enum.UserInputType.MouseButton1)) then drag=nil end
end)
listen(input.WindowFocusReleased,function() drag=nil closeMenu() end)
listen(input.InputBegan,function(e)
    if e.KeyCode==Enum.KeyCode.RightShift and not input:GetFocusedTextBox() then
        drag=nil closeMenu() gui.Enabled=not gui.Enabled
    elseif e.KeyCode==Enum.KeyCode.Escape then closeMenu() end
end)
local function cleanup()
    for _,connection in ipairs(connections) do connection:Disconnect() end
    table.clear(connections)
end
gui.Destroying:Connect(cleanup)
script.Destroying:Connect(function() cleanup() gui:Destroy() end)

local aim={
    {
        {"General",{"Enabled","AimEnabled",false},{"Disable on reload","DisableOnReload",true},
            {"Scope only","ScopeOnly",false},{"Switch delay","SwitchDelay",0,0,2,.05},
            {"Reaction time","ReactionTime",0,0,1,.01},{"Aim type","AimType","Linear",{"Linear","Ease in","Ease out"}}},
        {"Smoothing",{"Smooth","Smooth",.4,.05,1,.05},{"Speed","AimSpeed",.1,0,1,.01}},
    },{
        {"Target",{"Conditions","Conditions","Visible",{"Visible","All"}},{"Target type","TargetType","Surface",{"Surface","Center"}},
            {"Center","Center",true},{"Airborne","Airborne","Head",{"Head","Torso"}},
            {"Grounded","Grounded","Head",{"Head","Torso"}},{"Selection","Selection","Closest",{"Closest","Nearest cursor"}}},
        {"Field of view",{"Radius","Radius",70,50,600,10},{"Show circle","ShowCircle",false}},
    }
}
local function single(name,...)
    return {{{name,...}},{}}
end
local pages={
    {"Combat","Aim, timing and targeting settings","◎",{
        {"Aimbot",aim},
        {"Silent Aim",single("Silent Aim",{"Enabled","Silent",false},{"Radius","SilentRadius",200,50,600,10},{"Part","SilentPart","Head",{"Head","Torso"}})},
        {"Trigger",single("Trigger",{"Enabled","Trigger",false},{"Radius","TriggerRadius",80,20,300,10})},
        {"Rage",single("Rage",{"Enabled","Rage",false},{"Radius","RageRadius",200,50,600,10})},
        {"Spy",single("Spy",{"Remote spy","RemoteSpy",false},{"Anti-kick","AntiKick",false},{"Cloak","Cloak",false},{"AC bypass","ACBypass",false})}}},
    {"Movement","Ground and air settings","↗",{
        {"Ground",single("Movement",{"Speed override","SpeedOverride",false},{"Speed","Speed",16,16,30,1},
            {"Jump override","JumpOverride",false},{"Jump","Jump",50,50,120,5},{"Infinite jump","InfiniteJump",false},
            {"Humanize","Humanize",true},{"Anti AFK","AntiAFK",false})},
        {"Air",single("Air",{"Fly","Fly",false},{"Fly speed","FlySpeed",60,20,100,5},{"Noclip","Noclip",false})}}},
    {"Visuals","Display settings","◉",{
        {"Display",single("Overlay",{"Enabled","Overlay",false},
            {"Box","Box",true},{"Name","Name",true},{"Health","Health",true},{"Distance","Distance",true},
            {"Tracer","Tracer",false},{"Team","Team",false})},
        {"Tools",single("Tools",{"Connection audit","RunAudit","button"})}}},
    {"Skins","Skin changer","◆",{
        {"Skin changer",single("Skin changer",{"Rescan","Rescan","button"},{"Clear skin","ClearSkin","button"})}}},
    {"Appearance","Customize the menu","◇",{
        {"Theme",single("Interface",{"High contrast","Contrast",false},{"Panel opacity","Opacity",100,60,100,5})}}},
    {"Settings","Menu preferences","⚙",{
        {"Menu",single("Window",{"Show subtitle","ShowSubtitle",true},{"Tint sidebar","Glow",false})}}},
}
local function updateSetting(key,value)
    gui:SetAttribute(key,value)
    if key=="ShowSubtitle" then subtitle.Visible=value
    elseif key=="Opacity" then root.BackgroundTransparency=1-value/100
    elseif key=="Contrast" then subtitle.TextColor3=value and white or muted
    elseif key=="Glow" then sidebar.BackgroundColor3=value and selected or rail end
end
local function formatValue(n)
    return n%1==0 and tostring(n) or string.format("%.2f",n)
end
local function quantize(f,low,high,step)
    return math.clamp(low+math.round(math.clamp(f,0,1)*(high-low)/step)*step,low,high)
end
local function makeRow(parent,y,spec)
    local name,key,default,options,maximum,step=table.unpack(spec)
    local value=gui:GetAttribute(key)
    if value==nil then value=default updateSetting(key,value) end
    local row=box(parent,0,y,378,40)
    label(row,14,0,160,40,name,13)
    if type(default)=="boolean" then
        local switch=box(row,326,10,38,20,value and amber or inactive,10,true)
        local knob=box(switch,value and 20 or 2,2,16,16,value and white or muted,8)
        switch.Activated:Connect(function()
            closeMenu()
            value=not value
            updateSetting(key,value)
            animate(switch,{BackgroundColor3=value and amber or inactive})
            animate(knob,{Position=px(value and 20 or 2,2),BackgroundColor3=value and white or muted})
        end)
    elseif type(default)=="number" then
        local hit=box(row,172,3,136,34,nil,nil,true)
        local track=box(hit,0,15,136,4,line,2)
        local fill=box(track,0,0,0,4,amber,2)
        local thumb=box(track,0,-4,12,12,white,6)
        local field=outline(box(row,318,8,46,24,dark,5))
        local text=label(field,0,0,46,24,"",12,white,false,true)
        local function paint()
            local fraction=(value-options)/(maximum-options)
            fill.Size=UDim2.fromScale(fraction,1)
            thumb.Position=UDim2.new(fraction,-6,0,-4)
            text.Text=formatValue(value)
        end
        paint()
        beginDrag(hit,function(p)
            value=quantize((p.X-track.AbsolutePosition.X)/math.max(1,track.AbsoluteSize.X),options,maximum,step)
            updateSetting(key,value)
            paint()
        end)
    elseif default=="button" then
        local b=outline(box(row,202,7,162,26,dark,5,true))
        label(b,9,0,148,26,name,12,white,false,true)
        b.Activated:Connect(function()
            if key=="RunAudit" then pcall(K.audit_connections)
            elseif key=="Rescan" then scanCosmetics(); if rebuildSkinList then rebuildSkinList() end
            elseif key=="ClearSkin" then K.clearSkin(); if rebuildSkinList then rebuildSkinList() end end
        end)
    else
        local button=outline(box(row,202,7,162,26,dark,5,true))
        local current=label(button,9,0,130,26,value,12)
        label(button,137,0,20,26,"⌄",14,muted,false,true)
        button.Activated:Connect(function()
            closeMenu()
            popup=box(root,0,0,900,600,nil,nil,true)
            popup.ZIndex=20
            popup.Activated:Connect(closeMenu)
            local pos=(button.AbsolutePosition-root.AbsolutePosition)/scale.Scale
            local h=30*#options+6
            local menu=outline(box(popup,pos.X,pos.Y+h+32>600 and pos.Y-h-4 or pos.Y+30,162,h,card,7))
            for i,option in ipairs(options) do
                local choice=box(menu,3,3+30*(i-1),156,30,option==value and selected or card,5,true)
                label(choice,8,0,148,30,option,12,option==value and gold or white)
                choice.Activated:Connect(function()
                    value=option current.Text=option updateSetting(key,value) closeMenu()
                end)
            end
        end)
    end
end
local function draw(data)
    closeMenu() drag=nil contents:ClearAllChildren()
    for i,groups in ipairs(data) do
        local x,y=(i-1)*396,0
        for _,group in ipairs(groups) do
            local h=(#group-1)*40
            label(contents,x, y,370,32,group[1],16,white,true)
            local panel=outline(box(contents,x,y+34,378,h,card,8))
            for j=2,#group do
                local off=(j-2)*40
                if off>0 then box(panel,12,off,354,1,line) end
                makeRow(panel,off,group[j])
            end
            y+=h+50
        end
    end
end
local navigation={}
local rebuildSkinList
local function openPage(index)
    local page=pages[index]
    heading.Text=page[1] subtitle.Text=page[2]
    for i,item in ipairs(navigation) do
        item[1].BackgroundTransparency=i==index and 0 or 1
        item[2].TextColor3=i==index and gold or muted
    end
    tabs:ClearAllChildren()
    local buttons={}
    local function selectTab(n)
        for i,b in ipairs(buttons) do
            b[1].BackgroundTransparency=i==n and 0 or 1
            b[2].TextColor3=i==n and gold or white
        end
        draw(page[4][n][2])
    end
    for i,t in ipairs(page[4]) do
        local b=box(tabs,(i-1)*142,2,134,42,selected,8,true)
        buttons[i]={b,label(b,0,0,134,42,t[1],14,white,true,true)}
        b.Activated:Connect(function() selectTab(i) end)
    end
    selectTab(1)
end
for i,page in ipairs(pages) do
    local button=box(sidebar,16,86+(i-1)*60,56,48,selected,9,true)
    navigation[i]={button,label(button,0,0,56,48,page[3],24,muted,false,true)}
    button.Activated:Connect(function() openPage(i) end)
end
openPage(1)

--==========================================
--  BACKEND SYNC
--==========================================
gui.AttributeChanged:Connect(function(attribute)
    local val = gui:GetAttribute(attribute)
    local map = {
        ["AimEnabled"] = "aimbot",
        ["AimFOV"] = "aimbot_fov",
        ["Silent"] = "silent",
        ["SilentRadius"] = "silent_fov",
        ["SilentPart"] = "silent_part",
        ["Trigger"] = "trigger",
        ["Rage"] = "rage",
        ["SpeedOverride"] = "speed_enabled",
        ["JumpOverride"] = "jump_enabled",
        ["Fly"] = "fly",
        ["Noclip"] = "noclip",
        ["InfiniteJump"] = "infjump",
        ["Overlay"] = "esp",
        ["AimSpeed"] = "aimbot_smooth",
        ["Smooth"] = "aimbot_smooth",
        ["Box"] = "esp_box",
        ["Name"] = "esp_name",
        ["Health"] = "esp_health",
        ["Distance"] = "esp_distance",
        ["Tracer"] = "esp_tracer",
        ["Team"] = "esp_team",
        ["Radius"] = "aimbot_fov",
        ["SilentRadius"] = "silent_fov",
        ["TriggerRadius"] = "trigger_fov",
        ["RageRadius"] = "rage_fov",
        ["FlySpeed"] = "fly_speed",
        ["Speed"] = "speed",
        ["Jump"] = "jump",
        ["TargetType"] = "target_type",
        ["Selection"] = "selection",
        ["ReactionTime"] = "reaction_time",
        ["SwitchDelay"] = "switch_delay",
        ["DisableOnReload"] = "disable_reload",
        ["ScopeOnly"] = "scope_only",
        ["Conditions"] = "conditions",
        ["ShowCircle"] = "show_circle",
        ["InfiniteJump"] = "infjump",
        ["Humanize"] = "humanize",
        ["AntiAFK"] = "anti_afk",
        ["RemoteSpy"] = "remote_spy",
        ["AntiKick"] = "anti_kick",
        ["Cloak"] = "cloak",
        ["ACBypass"] = "ac_bypass",
    }
    local key = map[attribute]
    if key and Settings[key] ~= nil then
        Settings[key] = val
        if key == "silent" or key == "anti_kick" or key == "remote_spy" then
            refresh_namecall_state()
        elseif key == "cloak" and val then
            install_gc_gti_cloak()
        elseif key == "ac_bypass" then
            if val then install_ac_bypass() else uninstall_ac_bypass() end
        end
    end
end)

for attr, key in pairs({
    ["AimEnabled"] = "aimbot",
    ["AimFOV"] = "aimbot_fov",
    ["Silent"] = "silent",
    ["SilentRadius"] = "silent_fov",
    ["SilentPart"] = "silent_part",
    ["Trigger"] = "trigger",
    ["Rage"] = "rage",
    ["SpeedOverride"] = "speed_enabled",
    ["JumpOverride"] = "jump_enabled",
    ["Fly"] = "fly",
    ["Noclip"] = "noclip",
    ["InfiniteJump"] = "infjump",
    ["Overlay"] = "esp",
    ["AimSpeed"] = "aimbot_smooth",
    ["Smooth"] = "aimbot_smooth",
    ["Box"] = "esp_box",
    ["Name"] = "esp_name",
    ["Health"] = "esp_health",
    ["Distance"] = "esp_distance",
    ["Tracer"] = "esp_tracer",
    ["Team"] = "esp_team",
    ["Radius"] = "aimbot_fov",
    ["SilentRadius"] = "silent_fov",
    ["TriggerRadius"] = "trigger_fov",
    ["RageRadius"] = "rage_fov",
    ["FlySpeed"] = "fly_speed",
    ["Speed"] = "speed",
    ["Jump"] = "jump",
    ["TargetType"] = "target_type",
    ["Selection"] = "selection",
    ["ReactionTime"] = "reaction_time",
    ["SwitchDelay"] = "switch_delay",
    ["DisableOnReload"] = "disable_reload",
    ["ScopeOnly"] = "scope_only",
    ["Conditions"] = "conditions",
    ["ShowCircle"] = "show_circle",
    ["Humanize"] = "humanize",
    ["AntiAFK"] = "anti_afk",
    ["RemoteSpy"] = "remote_spy",
    ["AntiKick"] = "anti_kick",
    ["Cloak"] = "cloak",
    ["ACBypass"] = "ac_bypass",
}) do
    local val = gui:GetAttribute(attr)
    if val ~= nil and Settings[key] ~= nil then
        Settings[key] = val
        if key == "silent" or key == "anti_kick" or key == "remote_spy" then
            refresh_namecall_state()
        elseif key == "cloak" and val then
            install_gc_gti_cloak()
        elseif key == "ac_bypass" and val then
            install_ac_bypass()
        end
    end
end

gui:GetAttributeChangedSignal("Rage"):Connect(function()
    if gui:GetAttribute("Rage") then
        gui:SetAttribute("Trigger", false)
    end
end)
gui:GetAttributeChangedSignal("Trigger"):Connect(function()
    if gui:GetAttribute("Trigger") then
        gui:SetAttribute("Rage", false)
    end
end)

unload.Activated:Connect(function()
    gui:Destroy()
    K.destroy()
end)

--==========================================================================
--  Destroy
--==========================================================================
function K.destroy()
    if K.destroyed then return end
    K.destroyed = true

    K.clearSkin()

    if fly_body_vel then
        pcall(function() fly_body_vel:Destroy() end)
        fly_body_vel = nil
    end

    restore_spoof()
    uninstall_spoof_hook()
    uninstall_namecall_hook()
    uninstall_ac_bypass()

    local char = lp.Character
    if char then
        local hum = char:FindFirstChildOfClass("Humanoid")
        if hum then
            pcall(function()
                hum.WalkSpeed = 16
                hum.JumpPower = 50
            end)
        end
        for _, p in ipairs(char:GetDescendants()) do
            if p:IsA("BasePart") then p.CanCollide = true end
        end
    end

    for plr in pairs(Esp.boxes) do remove_esp_for(plr) end
    trove:destroy()
    if hidden then pcall(function() hidden:Destroy() end) end
    if K.onUnload_diag then pcall(K.onUnload_diag) end
    if K.onUnload_pcall then pcall(K.onUnload_pcall) end
    genv._KiciaFull = nil
    genv.KiciaFull = nil
end

genv.KiciaFull = K
print("[Kicia Full] loaded — silent OFF, whitelist empty, AC bypass OFF, "
    .. #Cosmetics.list .. " cosmetics, RightShift = UI")
print("[Kicia Full] To arm silent: run RemoteSpy on unlinked alt, "
    .. "fill Settings.silent_remote_names per header comment.")