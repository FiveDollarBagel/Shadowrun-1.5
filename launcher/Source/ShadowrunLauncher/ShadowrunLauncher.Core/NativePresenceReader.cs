using System.Buffers.Binary;
using System.Text;

namespace ShadowrunLauncher.Core;

public sealed record PresenceDisplay(string Details, string State)
{
    public static readonly PresenceDisplay Basic = new("Shadowrun (2007)", "Game running");
}

// Read-only equivalents of the existing MI roster/map readers and RS1 phase reader.
// No native game functions, locks, or methods are called. Two equal observations
// reduce torn reads; they are not a transaction or a source of ranked results.
public sealed class NativePresenceReader(Func<uint, int, byte[]> memory, uint imageBase)
{
    public const uint ImageSize = 0x18B8000;
    private int calls, bytes;
    private sealed record TeamScore(int Rna, int Lineage, uint Winner);
    private readonly record struct Snapshot(string Stage, string Map, string Mode, int? Players, TeamScore? Score, string Identity);
    private sealed class Unavailable : Exception { }

    private byte[] Read(uint address, int size)
    {
        if (address < 0x10000 || size <= 0 || size > 4096 || (ulong)address + (uint)size > 0x100000000UL ||
            ++calls > 4096 || (bytes += size) > 131072) throw new Unavailable();
        var result = memory(address, size);
        if (result.Length != size) throw new Unavailable();
        return result;
    }
    private static uint U(byte[] b, int offset = 0) => BinaryPrimitives.ReadUInt32LittleEndian(b.AsSpan(offset));
    private uint Word(uint address) => U(Read(address, 4));
    private uint At(uint rva) => checked(imageBase + rva);
    private static uint Add(uint p, uint n) => checked(p + n);

    public void ValidateImage()
    {
        calls = bytes = 0;
        var dos = Read(imageBase, 64); var peOffset = U(dos, 0x3c);
        if (dos[0] != 'M' || dos[1] != 'Z' || peOffset < 64 || peOffset > 4096) throw new InvalidDataException("Unsupported game image.");
        var pe = Read(At(peOffset), 96);
        if (U(pe) != 0x4550 || pe[4] != 0x4c || pe[5] != 1 || pe[24] != 0x0b || pe[25] != 1 || U(pe, 80) != ImageSize)
            throw new InvalidDataException("Unsupported game layout.");
        var signatures = new (uint Rva, string Hex)[] {
            (0x23d950,"8b81280e00008b400883c008c3"), // native GameUser collection getter
            (0x3166d2,"8b705483c0603bf0"), // bounded roster traversal
            (0x280cd0,"8d81b80f0000c3"), // live session settings getter
            (0xe6f10,"8b4128c3"), // map count
            (0xea990,"8b098bc1f7d033c1"), // localized text pointer decoder
            (0x11fbf0,"8b4424048b10895154c20400"), // native team score field
            (0x350630,"8b4424048981c8020000c20400") // native winner field
        };
        foreach (var s in signatures)
        {
            var expected = Convert.FromHexString(s.Hex);
            if (!Read(At(s.Rva), expected.Length).SequenceEqual(expected)) throw new InvalidDataException("Unsupported game signatures.");
        }
    }

    public PresenceDisplay Capture()
    {
        calls = bytes = 0;
        try
        {
            var first = Once(); var second = Once();
            if (first != second) return PresenceDisplay.Basic;
            var state = first.Stage;
            if (first.Stage is "In Match" or "Match Complete")
            {
                var summary = ScoreText(first.Score, first.Stage == "Match Complete");
                if (summary.Length > 0) state += " · " + summary;
            }
            else if (first.Players is int count) state += $" · {count} " + (count == 1 ? "player" : "players");
            var details = string.IsNullOrEmpty(first.Map) ? "Shadowrun (2007)" : first.Map;
            if (first.Mode.Length > 0) details += " — " + first.Mode;
            return new PresenceDisplay(details, state);
        }
        catch (Exception) { return PresenceDisplay.Basic; }
    }

    private Snapshot Once()
    {
        uint ui = Word(At(0xdb63d8));
        var scenes = Read(Add(ui, 0x64), 8);
        uint scene = U(scenes); if (scene == 0) scene = U(scenes, 4);
        uint sceneType = scene == 0 ? 0 : Word(scene);
        string? front = sceneType == At(0xb0b74c) ? "Main Menu" :
            sceneType == At(0xb0d124) || sceneType == At(0xb0d17c) ? "Browsing Servers" :
            sceneType == At(0xb0ba5c) || sceneType == At(0xb0bba4) || sceneType == At(0xb0c21c) ? "In Menus" : null;
        var identity = $"{ui:x}:{scene:x}:{sceneType:x}:{Convert.ToHexString(scenes)}";
        if (front is not null)
        {
            CheckScene(ui, scenes, scene, sceneType);
            return new Snapshot(front, "", "", null, null, identity);
        }
        uint manager = At(0x153e520), state = Word(Add(manager, 0x68));
        if (state != 7) throw new Unavailable();
        uint game = Word(At(0xe7905c));
        uint type = Word(game);
        if (type != At(0xb486b4) && type != At(0xb489a4) && type != At(0xb48c84)) throw new Unavailable();
        uint phase = Word(Add(game, 0xa8));
        bool lobbyScene = sceneType == At(0xb0b85c) || sceneType == At(0xb0b8dc) || sceneType == At(0xb0cf3c);
        // A standing party can also have manager state 7. Require an actual lobby
        // scene at phase 0; never call an arbitrary frontend party "In Lobby".
        string stage = phase switch {
            0 when lobbyScene => "In Lobby",
            1 or 2 => "Loading Match",
            3 or 4 or 5 or 6 or 7 or 8 => "In Match",
            9 => "Match Complete",
            _ => throw new Unavailable()
        };
        int? players = null; string rosterIdentity = "";
        try { (players, rosterIdentity) = Roster(manager); } catch (Exception) { }
        string map = "", mapIdentity = "";
        try { (map, mapIdentity) = Map(game); } catch (Exception) { }
        string mode = "", modeIdentity = "";
        try { (mode, modeIdentity) = Mode(game); } catch (Exception) { }
        TeamScore? score = null; string scoreIdentity = "";
        if (phase >= 3 && phase <= 9)
        {
            try { (score, scoreIdentity) = Scores(game, phase == 9); } catch (Exception) { }
        }
        if (Word(Add(manager, 0x68)) != state || Word(At(0xe7905c)) != game || Word(game) != type || Word(Add(game, 0xa8)) != phase)
            throw new Unavailable();
        CheckScene(ui, scenes, scene, sceneType);
        return new Snapshot(stage, map, mode, players, score, identity + $":{game:x}:{phase}:{rosterIdentity}:{mapIdentity}:{modeIdentity}:{scoreIdentity}");
    }

    private static string ScoreText(TeamScore? score, bool complete)
    {
        if (score is null) return "";
        int rna = score.Rna, lineage = score.Lineage;
        if (rna == lineage)
        {
            // "Tied" reports the scores, not a guessed final draw decision.
            return !complete || score.Winner == 255 ? $"Tied {rna}–{lineage}" : "";
        }
        uint leader = rna > lineage ? 0u : 1u;
        if (complete && score.Winner != leader) return "";
        string team = leader == 0 ? "RNA" : "Lineage";
        return $"{team} {(complete ? "wins" : "leads")} {Math.Max(rna, lineage)}–{Math.Min(rna, lineage)}";
    }

    private (string, string) Mode(uint game)
    {
        uint encoded = Word(Add(game, 0x3c));
        string value = Text(encoded ^ 0xaaaaaaaa, true);
        if (string.IsNullOrWhiteSpace(value) || value.Length > 24 || value.Any(c => char.IsControl(c) || char.IsSurrogate(c)))
            throw new Unavailable();
        if (Word(Add(game, 0x3c)) != encoded) throw new Unavailable();
        return (value, $"{encoded:x}:{value}");
    }

    private (TeamScore, string) Scores(uint game, bool terminal)
    {
        uint refs = Word(Add(game, 0x44)), count = Word(Add(game, 0x48));
        if (count != 2) throw new Unavailable();
        var handles = Read(refs, 8);
        int? rna = null, lineage = null;
        var identity = new StringBuilder();
        for (int i = 0; i < 2; i++)
        {
            uint handle = U(handles, i * 4), slot = At(0xde8cf0 + (handle & 65535) * 8);
            var entry = Read(slot, 8);
            if (U(entry, 4) != handle) throw new Unavailable();
            uint obj = U(entry); var team = Read(obj, 0x58);
            // Exact retail Team@Adept RTTI, not an arbitrary in-image vtable.
            if (U(team) != At(0xb21b34)) throw new Unavailable();
            uint id = U(team, 0x2c);
            int score = BinaryPrimitives.ReadInt32LittleEndian(team.AsSpan(0x54));
            if (score < 0 || score > 999) throw new Unavailable();
            if (id == 0 && rna is null) rna = score;
            else if (id == 1 && lineage is null) lineage = score;
            else throw new Unavailable();
            if (!Read(slot, 8).SequenceEqual(entry) || Word(obj) != U(team) ||
                Word(Add(obj, 0x2c)) != id || Word(Add(obj, 0x54)) != (uint)score) throw new Unavailable();
            identity.Append($"{handle:x}:{obj:x}:{id}:{score};");
        }
        uint winner = terminal ? Word(Add(game, 0x2c8)) : 255;
        if (Word(Add(game, 0x44)) != refs || Word(Add(game, 0x48)) != count || !Read(refs, 8).SequenceEqual(handles) ||
            (terminal && Word(Add(game, 0x2c8)) != winner)) throw new Unavailable();
        if (rna is null || lineage is null) throw new Unavailable();
        return (new TeamScore(rna.Value, lineage.Value, winner), $"{refs:x}:{identity}:{winner}");
    }

    private void CheckScene(uint ui, byte[] scenes, uint scene, uint type)
    {
        if (Word(At(0xdb63d8)) != ui || !Read(Add(ui, 0x64), 8).SequenceEqual(scenes) || (scene == 0 ? 0 : Word(scene)) != type) throw new Unavailable();
    }

    private (int, string) Roster(uint manager)
    {
        uint owner = Word(Add(manager, 0xe28)), root = Word(Add(owner, 8));
        uint collection = Add(root, 8), end = Add(collection, 0x60), node = Word(Add(collection, 0x54));
        uint first = node; var seen = new HashSet<uint>(); var users = new HashSet<uint>(); var fingerprint = new StringBuilder();
        while (node != end)
        {
            if (seen.Count >= 16 || !seen.Add(node)) throw new Unavailable();
            var link = Read(Add(node, 0x50), 8); uint user = U(link);
            if (!users.Add(user) || Word(user) != At(0xb3e2d8)) throw new Unavailable();
            if (!Read(Add(node, 0x50), 8).SequenceEqual(link)) throw new Unavailable();
            fingerprint.Append($"{node:x}-{Convert.ToHexString(link)};");
            node = U(link, 4);
        }
        if (seen.Count == 0 || Word(Add(manager, 0xe28)) != owner || Word(Add(owner, 8)) != root || Word(Add(collection, 0x54)) != first)
            throw new Unavailable();
        return (seen.Count, $"{owner:x}:{root:x}:{fingerprint}");
    }

    private string Text(uint p, bool wide)
    {
        if (p == 0) return "";
        var result = new StringBuilder(); int stride = wide ? 2 : 1;
        // Read at most 32 bytes at a time, never across a 4 KiB page boundary.
        if (wide && (p & 1) != 0) throw new Unavailable();
        for (uint offset = 0; offset < 260 * stride;)
        {
            uint address = Add(p, offset);
            int size = Math.Min(32, Math.Min(4096 - (int)(address & 4095), 260 * stride - (int)offset));
            var data = Read(address, size);
            for (int i = 0; i < size; i += stride)
            {
                int c = wide ? BinaryPrimitives.ReadUInt16LittleEndian(data.AsSpan(i)) : data[i];
                if (c == 0) return result.ToString();
                result.Append((char)c);
            }
            offset += (uint)size;
        }
        throw new Unavailable();
    }

    private (string, string) Map(uint game)
    {
        uint selected = Word(At(0x153f4f0)); string key = Text(selected, false);
        if (key.Length == 0) throw new Unavailable();
        uint refs = Word(Add(game, 0x24)), count = Word(Add(game, 0x28));
        if (count == 0 || count > 64) throw new Unavailable();
        var handles = Read(refs, checked((int)count * 4));
        string label = "", matchIdentity = ""; bool matched = false;
        for (int i = 0; i < count; i++)
        {
            uint handle = U(handles, i * 4), slot = At(0xde8cf0 + (handle & 65535) * 8);
            var slotData = Read(slot, 8);
            if (U(slotData, 4) != handle) continue;
            uint obj = U(slotData); var value = Read(obj, 0x38);
            if (U(value) != At(0xb21a54)) continue;
            string a = Text(U(value, 0x2c), false), b = Text(U(value, 0x30), false), c = Text(U(value, 0x34), false);
            string resourceKey = a + ":" + b + (c.Trim(' ', '\t').Length == 0 ? "" : ":" + c);
            if (key != resourceKey) continue;
            if (matched) throw new Unavailable();
            matched = true;
            label = Text(U(value, 0x24) ^ 0xaaaaaaaa, true);
            if (!Read(slot, 8).SequenceEqual(slotData) || !Read(obj, 0x38).SequenceEqual(value)) throw new Unavailable();
            matchIdentity = $"{handle:x}:{obj:x}:{Convert.ToHexString(value)}";
        }
        if (!matched || label.Length == 0 || label.Length > 100 || label.Any(c => char.IsControl(c) || char.IsSurrogate(c))) throw new Unavailable();
        if (Word(At(0x153f4f0)) != selected || Text(selected, false) != key || Word(Add(game, 0x24)) != refs ||
            Word(Add(game, 0x28)) != count || !Read(refs, handles.Length).SequenceEqual(handles)) throw new Unavailable();
        return (label, $"{selected:x}:{key}:{matchIdentity}");
    }
}
