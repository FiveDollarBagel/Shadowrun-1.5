using System.Buffers.Binary;
using System.Text.Json;
using System.Threading.Channels;

namespace ShadowrunLauncher.Core;

// Local IPC only. Never accepts auth tokens, game tickets, or user information.
public sealed class DiscordPresence : IAsyncDisposable
{
    public const string ApplicationId = "100000000000000000";
    private readonly Stream stream;
    private readonly CancellationTokenSource readerStop = new();
    private readonly SemaphoreSlim writer = new(1, 1);
    private readonly Channel<Packet> inbox = Channel.CreateBounded<Packet>(32);
    private readonly Task reader;
    private readonly TimeSpan timeout;
    private sealed record Packet(int Operation, byte[] Body);

    public DiscordPresence(Stream stream, TimeSpan? timeout = null)
    {
        this.stream = stream;
        this.timeout = timeout ?? TimeSpan.FromSeconds(3);
        reader = ReadLoopAsync();
    }

    public async Task HandshakeAsync(CancellationToken ct)
    {
        using var deadline = Deadline(ct);
        await SendJsonAsync(0, new { v = 1, client_id = ApplicationId }, deadline.Token);
        await AckAsync(null, deadline.Token);
    }

    public async Task SetAsync(int processId, long startSeconds, bool clear, CancellationToken ct, PresenceDisplay? display = null)
    {
        var nonce = Guid.NewGuid().ToString("N");
        display ??= PresenceDisplay.Basic;
        object? activity = clear ? null : new
        {
            details = display.Details, state = display.State,
            timestamps = new { start = startSeconds },
            assets = new { large_image = "shadowrun_logo", large_text = "Shadowrun" }
        };
        using var deadline = Deadline(ct);
        await SendJsonAsync(1, new { cmd = "SET_ACTIVITY", args = new { pid = processId, activity }, nonce }, deadline.Token);
        await AckAsync(nonce, deadline.Token);
    }

    public async Task RunAsync(int processId, long startSeconds, CancellationToken gameEnded,
        Action confirmed, TimeSpan? refresh = null, Func<PresenceDisplay>? currentDisplay = null)
    {
        await HandshakeAsync(gameEnded);
        PresenceDisplay? previous = null;
        var lastSent = DateTime.MinValue;
        try
        {
            while (true)
            {
                gameEnded.ThrowIfCancellationRequested();
                PresenceDisplay display;
                try { display = currentDisplay?.Invoke() ?? PresenceDisplay.Basic; }
                catch (Exception) { display = PresenceDisplay.Basic; }
                gameEnded.ThrowIfCancellationRequested();
                if (display != previous || DateTime.UtcNow - lastSent >= TimeSpan.FromSeconds(15))
                {
                    await SetAsync(processId, startSeconds, false, gameEnded, display);
                    previous = display;
                    lastSent = DateTime.UtcNow;
                    confirmed();
                }
                // A closed/broken pipe wakes this immediately; pings are handled by the reader.
                var delay = Task.Delay(refresh ?? TimeSpan.FromSeconds(15), gameEnded);
                if (await Task.WhenAny(reader, delay) == reader)
                {
                    await reader;
                    throw new IOException("Discord IPC ended.");
                }
                await delay;
            }
        }
        finally
        {
            if (gameEnded.IsCancellationRequested)
            {
                try { await SetAsync(processId, startSeconds, true, CancellationToken.None); }
                catch (Exception) { /* Closing the pipe also removes this session's activity. */ }
            }
        }
    }

    private CancellationTokenSource Deadline(CancellationToken ct)
    {
        var result = CancellationTokenSource.CreateLinkedTokenSource(ct);
        result.CancelAfter(timeout);
        return result;
    }

    private async Task AckAsync(string? nonce, CancellationToken ct)
    {
        for (var i = 0; i < 12; i++)
        {
            var packet = await inbox.Reader.ReadAsync(ct);
            if (packet.Operation != 1) throw new IOException("Unexpected Discord IPC frame.");
            using var json = JsonDocument.Parse(packet.Body);
            var root = json.RootElement;
            var evt = root.TryGetProperty("evt", out var ev) && ev.ValueKind == JsonValueKind.String ? ev.GetString() : null;
            if (evt == "ERROR") throw new IOException("Discord rejected presence.");
            if (nonce is null && evt == "READY") return;
            if (nonce is not null && root.TryGetProperty("nonce", out var n) && n.ValueKind == JsonValueKind.String && n.GetString() == nonce) return;
        }
        throw new IOException("Discord acknowledgement missing.");
    }

    private async Task ReadLoopAsync()
    {
        Exception? error = null;
        try
        {
            var header = new byte[8];
            while (true)
            {
                await stream.ReadExactlyAsync(header, readerStop.Token);
                int op = BinaryPrimitives.ReadInt32LittleEndian(header);
                int length = BinaryPrimitives.ReadInt32LittleEndian(header.AsSpan(4));
                if (length < 0 || length > 65536) throw new IOException("Invalid Discord IPC length.");
                var body = new byte[length];
                await stream.ReadExactlyAsync(body, readerStop.Token);
                if (op == 3)
                {
                    using var deadline = Deadline(readerStop.Token);
                    await SendFrameAsync(4, body, deadline.Token);
                }
                else if (op == 2) throw new IOException("Discord disconnected.");
                else if (!inbox.Writer.TryWrite(new Packet(op, body))) throw new IOException("Discord IPC inbox full.");
            }
        }
        catch (Exception e) { error = e; }
        finally { inbox.Writer.TryComplete(error); }
    }

    private Task SendJsonAsync(int op, object value, CancellationToken ct) => SendFrameAsync(op, JsonSerializer.SerializeToUtf8Bytes(value), ct);
    private async Task SendFrameAsync(int op, byte[] body, CancellationToken ct)
    {
        if (body.Length > 65536) throw new IOException("Discord IPC payload too large.");
        var frame = new byte[8 + body.Length];
        BinaryPrimitives.WriteInt32LittleEndian(frame, op);
        BinaryPrimitives.WriteInt32LittleEndian(frame.AsSpan(4), body.Length);
        body.CopyTo(frame, 8);
        await writer.WaitAsync(ct);
        try { await stream.WriteAsync(frame, ct); }
        finally { writer.Release(); }
    }

    public async ValueTask DisposeAsync()
    {
        readerStop.Cancel();
        stream.Dispose();
        await reader;
        readerStop.Dispose();
        writer.Dispose();
    }
}
