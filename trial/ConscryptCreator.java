import java.security.Provider;
import java.util.Map;
import org.apache.kafka.common.security.auth.SecurityProviderCreator;

/** Hands Conscrypt to Kafka's setting security.providers. */
public class ConscryptCreator implements SecurityProviderCreator {
    @Override
    public void configure(Map<String, ?> config) { }

    @Override
    public Provider getProvider() {
        return org.conscrypt.Conscrypt.newProvider();
    }
}
