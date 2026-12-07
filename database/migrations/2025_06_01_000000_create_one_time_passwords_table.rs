use laravel::db::AnyTransaction;

pub async fn migrate(tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .create("one_time_passwords", |table| {
            table.id();

            table.string("password");
            table.text("origin_properties").nullable();

            table.date_time("expires_at").index();
            table.morphs("authenticatable");

            table.timestamps();
        })
        .await
}
