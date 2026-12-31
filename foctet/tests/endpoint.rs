#![cfg(all(feature = "endpoint", not(target_arch = "wasm32")))]
use foctet::{
    ConnectionPolicy, Discovery, Endpoint, EndpointAddr, EndpointId, IdentityKeyPair, Scope,
};

#[tokio::test]
async fn public_entry_points_do_not_require_a_service() {
    let key = IdentityKeyPair::try_generate().unwrap();
    let id: EndpointId = key.endpoint_id().to_string().parse().unwrap();
    let address = EndpointAddr::from(id);
    assert_eq!(address.id(), id);
    assert!(address.hints().is_empty());
    let endpoint = Endpoint::builder()
        .identity(key)
        .namespace([1; 16])
        .discovery(Discovery::local_only())
        .scope(Scope::LanOnly)
        .policy(ConnectionPolicy::DirectOnly)
        .bind()
        .await
        .unwrap();
    assert_eq!(endpoint.id(), id);
    assert!(endpoint.connect(address).await.is_err());
    endpoint.close().await;
}
