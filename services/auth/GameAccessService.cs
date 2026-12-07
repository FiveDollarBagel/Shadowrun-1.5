using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace Shadowrun.Auth;

public sealed record LaunchRequest(string? ProofHash, string? RecoverToken);
public sealed record LaunchReply(string Ticket, uint PlayerTag, string Username, int ExpiresIn);
public sealed record GameAccount(uint Tag, string Username);
public sealed record GameLease(string UserId, string TicketHash, string ProofHash, string Username,
    DateTimeOffset Expires, bool Redeemed);
public sealed record GameState(uint NextTag, Dictionary<string, GameAccount> Accounts,
    Dictionary<string, GameLease> Leases);

// One writer and atomic, durable snapshots. Account tags are allocated, never
// truncated from Discord snowflakes, recycled, or derived from a PID/name.
public sealed class GameAccessService : IDisposable
{
    private readonly object gate = new();
    private readonly AuthService auth;
    private readonly TimeProvider clock;
    private readonly string path;
    private readonly FileStream writerLock;
    private GameState state;
    public const int LeaseSeconds = 180;
    public GameAccessService(AuthService auth, string path, TimeProvider? clock = null)
    {
        this.auth = auth; this.path = Path.GetFullPath(path); this.clock = clock ?? TimeProvider.System;
        Directory.CreateDirectory(Path.GetDirectoryName(this.path)!);
        writerLock = new FileStream(this.path + ".lock", FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None);
        try
        {
            state = File.Exists(this.path)
                ? JsonSerializer.Deserialize<GameState>(File.ReadAllBytes(this.path)) ?? throw new InvalidDataException("Missing game account state")
                : new(0x20000000, [], []);
            if (state.NextTag < 0x20000000 || state.NextTag >= 0x60000000 ||
                state.Accounts.Count > 100000 || state.Leases.Count > 10000 ||
                state.Accounts.Values.Select(a => a.Tag).Distinct().Count() != state.Accounts.Count ||
                state.Accounts.Any(p => !ValidId(p.Key) || p.Value.Tag < 0x20000000 || p.Value.Tag >= state.NextTag) ||
                state.Leases.Any(p => !state.Accounts.ContainsKey(p.Key) || p.Value.UserId != p.Key ||
                    !ValidSecret(p.Value.ProofHash) || !ValidSecret(p.Value.TicketHash)))
                throw new InvalidDataException("Invalid game account state; restore a backup, do not reset identities");
        }
        catch { writerLock.Dispose(); throw; }
    }
    public void Dispose() => writerLock.Dispose();
    private DateTimeOffset Now => clock.GetUtcNow();
    private static bool ValidId(string s) => Regex.IsMatch(s, @"\A[0-9]{17,20}\z");
    private static bool ValidSecret(string? s) => s is not null && Regex.IsMatch(s, @"\A[0-9A-F]{64}\z");
    private static string SecretHash(string? s)
    {
        if (!ValidSecret(s)) throw new AuthFailure(401, "invalid_game_ticket");
        return AuthService.Hash(s!);
    }
    private GameState Copy() => new(state.NextTag, new(state.Accounts),
        state.Leases.Where(p => p.Value.Expires > Now).ToDictionary(p => p.Key, p => p.Value));
    private void Commit(GameState next)
    {
        var temporary = path + "." + AuthService.Random() + ".tmp";
        try
        {
            using (var f = new FileStream(temporary, FileMode.CreateNew, FileAccess.Write, FileShare.None, 4096, FileOptions.WriteThrough))
            {
                if (OperatingSystem.IsLinux()) File.SetUnixFileMode(temporary, UnixFileMode.UserRead | UnixFileMode.UserWrite);
                f.Write(JsonSerializer.SerializeToUtf8Bytes(next)); f.Flush(true);
            }
            File.Move(temporary, path, true); state = next;
        }
        finally { if (File.Exists(temporary)) File.Delete(temporary); }
    }
    public async Task<LaunchReply> IssueAsync(string? session, LaunchRequest request, CancellationToken ct)
    {
        if (!ValidSecret(request.ProofHash)) throw new AuthFailure(400, "invalid_proof");
        // Never trust a client-supplied name, Discord ID, or membership flag.
        var user = await auth.VerifyAsync(session, ct);
        if (!user.Allowed) throw new AuthFailure(403, "not_member");
        if (!ValidId(user.UserId) || user.DisplayName.Length is < 2 or > 32 ||
            user.DisplayName.Any(c => c < 0x21 || c > 0x7e))
            throw new AuthFailure(422, "unsupported_username");
        lock (gate)
        {
            var next = Copy();
            if (next.Leases.Values.Any(l => l.ProofHash == request.ProofHash)) throw new AuthFailure(400, "proof_reused");
            if (next.Leases.TryGetValue(user.UserId, out var existing) &&
                (!ValidSecret(request.RecoverToken) || SecretHash(request.RecoverToken) != existing.ProofHash))
                throw new AuthFailure(409, "game_already_running");
            // Recovery proves possession of the previous game secret. The
            // launcher only supplies it after checking the old process is gone.
            // Replacement immediately invalidates the previous game's heartbeat.
            if (existing is not null && existing.ProofHash == request.ProofHash)
                throw new AuthFailure(400, "proof_reused");
            if (!next.Accounts.TryGetValue(user.UserId, out var account))
            {
                if (next.NextTag >= 0x5fffffff || next.Accounts.Count >= 100000) throw new AuthFailure(503, "capacity");
                account = new(next.NextTag, user.DisplayName); next = next with { NextTag = next.NextTag + 1 };
            }
            next.Accounts[user.UserId] = account with { Username = user.DisplayName };
            var ticket = AuthService.Random();
            next.Leases[user.UserId] = new(user.UserId, AuthService.Hash(ticket), request.ProofHash!,
                user.DisplayName, Now.AddSeconds(60), false);
            Commit(next);
            return new(ticket, account.Tag, user.DisplayName, 60);
        }
    }
    public byte[] Redeem(string ticket, string proof)
    {
        var ticketHash = SecretHash(ticket); var proofHash = SecretHash(proof);
        lock (gate)
        {
            var next = Copy();
            var lease = next.Leases.Values.SingleOrDefault(l => l.TicketHash == ticketHash && l.ProofHash == proofHash)
                ?? throw new AuthFailure(401, "invalid_game_ticket");
            // Idempotent retry of the identical proof handles a lost HTTP reply.
            lease = lease with { Redeemed = true, Expires = Now.AddSeconds(LeaseSeconds) };
            next.Leases[lease.UserId] = lease; Commit(next);
            var result = new byte[48];
            "SRA1"u8.CopyTo(result); BinaryPrimitives.WriteUInt32LittleEndian(result.AsSpan(4), state.Accounts[lease.UserId].Tag);
            BinaryPrimitives.WriteUInt32LittleEndian(result.AsSpan(8), LeaseSeconds);
            Encoding.ASCII.GetBytes(lease.Username).CopyTo(result, 12);
            return result;
        }
    }
    public void Heartbeat(string proof)
    {
        var hash = SecretHash(proof);
        lock (gate)
        {
            var next = Copy();
            var lease = next.Leases.Values.SingleOrDefault(l => l.ProofHash == hash && l.Redeemed)
                ?? throw new AuthFailure(401, "game_session_expired");
            next.Leases[lease.UserId] = lease with { Expires = Now.AddSeconds(LeaseSeconds) }; Commit(next);
        }
    }
    // Sign only the active lease owner's RHP1 dedicated challenge. The signing
    // key lives on the VPS, never in a client, directory row or response.
    public byte[] AdmissionProof(string proof, byte[] packet, byte[] serverKey)
    {
        if (serverKey.Length != 32) throw new AuthFailure(503, "admission_unavailable");
        var hash = SecretHash(proof);
        if (packet.Length != 112 || !packet.AsSpan(0, 4).SequenceEqual("RHP1"u8) ||
            packet[4] != 1 || packet[5] != 3 || packet[6] != 0 || packet[7] != 0 ||
            packet.AsSpan(64, 32).ContainsAnyExcept((byte)0) ||
            BinaryPrimitives.ReadUInt32LittleEndian(packet.AsSpan(108)) != 2 ||
            BinaryPrimitives.ReadUInt32LittleEndian(packet.AsSpan(104)) == 0 ||
            !packet.AsSpan(8, 8).ContainsAnyExcept((byte)0) ||
            !packet.AsSpan(16, 16).ContainsAnyExcept((byte)0) ||
            !packet.AsSpan(32, 32).ContainsAnyExcept((byte)0))
            throw new AuthFailure(400, "invalid_admission_challenge");
        lock (gate)
        {
            var lease = state.Leases.Values.SingleOrDefault(l => l.ProofHash == hash && l.Redeemed && l.Expires > Now)
                ?? throw new AuthFailure(401, "game_session_expired");
            var expected = 0x5348525500000000UL | state.Accounts[lease.UserId].Tag;
            if (BinaryPrimitives.ReadUInt64LittleEndian(packet.AsSpan(96)) != expected)
                throw new AuthFailure(403, "identity_mismatch");
            var message = new byte[72];
            packet.AsSpan(8, 56).CopyTo(message);
            packet.AsSpan(96, 16).CopyTo(message.AsSpan(56));
            return HMACSHA256.HashData(serverKey, message);
        }
    }
    public void Release(string proof)
    {
        var hash = SecretHash(proof);
        lock (gate)
        {
            var next = Copy(); var lease = next.Leases.Values.SingleOrDefault(l => l.ProofHash == hash);
            if (lease is null) return;
            next.Leases.Remove(lease.UserId); Commit(next);
        }
    }
}
