use laravel::db::AnyTransaction;

pub async fn migrate(tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .create("quebec_impact_assessments", |table| {
            table.id();
            table.string("title");
            table.string("type").length(20).default("project");
            // laravel-rust-quebec-governance ProcessingActivity, no foreign key so table order doesn't matter.
            table.big_integer("processing_activity_id").nullable().index();
            table.text("description").nullable();
            table.text("necessity").nullable();
            table.json("risks").nullable();
            table.text("person_in_charge_opinion").nullable();
            // Outside Quebec (s. 17).
            table.string("destination").nullable();
            table.text("legal_framework").nullable();
            table.boolean("adequate_protection").nullable();
            // Project (s. 3.3): the system can communicate computerized information in a structured,
            // commonly used format.
            table.boolean("portability").nullable();
            table.string("status").length(10).default("draft");
            table.timestamp("approved_at").nullable();
            table.string("approved_by").nullable();
            table.timestamp("next_review_at").nullable().index();
            table.timestamp("created_at");
            table.timestamp("updated_at");
        })
        .await
}
