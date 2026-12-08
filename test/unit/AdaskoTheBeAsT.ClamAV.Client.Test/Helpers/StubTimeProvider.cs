using System;

namespace AdaskoTheBeAsT.ClamAV.Client.Test.Helpers;

internal sealed class StubTimeProvider : TimeProvider
{
    private DateTimeOffset _utcNow;

    public StubTimeProvider(DateTimeOffset initialUtc)
    {
        _utcNow = initialUtc;
    }

    public override DateTimeOffset GetUtcNow() => _utcNow;

    public void Advance(TimeSpan delta) => _utcNow = _utcNow.Add(delta);
}
