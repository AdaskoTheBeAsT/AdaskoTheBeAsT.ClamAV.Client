using Xunit;

namespace AdaskoTheBeAsT.ClamAV.Client.IntegrationTest;

[CollectionDefinition(Name)]
public sealed class ClamAvContainerCollection : ICollectionFixture<ClamAvContainerFixture>
{
    public const string Name = "ClamAvContainer";
}
