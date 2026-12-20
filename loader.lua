-- kicia_loader.lua — fetch, validate, compile, run
-- Guarded wrapper around kicia_full.lua. Catches a 404 page, a BOM, and a runtime error.
local URL = "https://raw.githubusercontent.com/iutepr/kicia-rebuild/refs/heads/main/kicia_full.lua"

local ok, src = pcall(game.HttpGet, game, URL, true)
if not ok or type(src) ~= "string" or #src < 100 then
    warn("[Kicia Full] fetch failed: " .. tostring(src))
    return
end

-- Strip UTF-8 BOM if the host added one; loadstring fails on the first byte.
src = src:gsub("^\239\187\191", "")

local chunk, err = loadstring(src, "=KiciaFull")
if not chunk then
    warn("[Kicia Full] compile failed: " .. tostring(err))
    return
end

local run_ok, run_err = pcall(chunk)
if not run_ok then
    warn("[Kicia Full] runtime error: " .. tostring(run_err))
end
