#include "postgres.h"
#include "fmgr.h"
#include "miscadmin.h"
#include "executor/executor.h"
#include "executor/spi.h"
#include "executor/tuptable.h"
#include "nodes/execnodes.h"
#include "utils/builtins.h"
#include "utils/lsyscache.h"
#include "utils/acl.h"
#include "utils/array.h"
#include "catalog/pg_type.h"
#include "nodes/pg_list.h"
#include "tcop/dest.h"

PG_MODULE_MAGIC;

/* -------------------------------------------------------------------------
 * Hook state
 * -------------------------------------------------------------------------
 */
static ExecutorRun_hook_type    prev_ExecutorRun    = NULL;
static ExecutorFinish_hook_type prev_ExecutorFinish = NULL;

void _PG_init(void);
void _PG_fini(void);
PG_FUNCTION_INFO_V1(pg_dataencrypt_version);

/* Forward declarations */
static void pg_dataencrypt_ExecutorRun(QueryDesc *queryDesc, ScanDirection direction, uint64 count);
static void pg_dataencrypt_ExecutorFinish(QueryDesc *queryDesc);

/* -------------------------------------------------------------------------
 * Version function
 * -------------------------------------------------------------------------
 */
Datum
pg_dataencrypt_version(PG_FUNCTION_ARGS)
{
    PG_RETURN_TEXT_P(cstring_to_text("pg_dataencrypt v1.0.0"));
}

/* -------------------------------------------------------------------------
 * Helper: check whether current_user_oid is a member of any role in the
 * text[] array stored as a Datum.
 * -------------------------------------------------------------------------
 */
static bool
is_user_in_role_array(Datum array_datum, Oid current_user_oid)
{
    ArrayType  *arr = DatumGetArrayTypeP(array_datum);
    Datum      *elem_values;
    bool       *elem_nulls;
    int         num_elems;
    int         i;

    deconstruct_array(arr, TEXTOID, -1, false, TYPALIGN_INT,
                      &elem_values, &elem_nulls, &num_elems);

    for (i = 0; i < num_elems; i++)
    {
        char *role_name;
        Oid   role_oid;

        if (elem_nulls[i])
            continue;

        role_name = TextDatumGetCString(elem_values[i]);
        role_oid  = get_role_oid(role_name, true);   /* missing_ok = true */

        ereport(DEBUG1,
                (errmsg("pg_dataencrypt: checking role '%s' (oid=%u) against user oid=%u",
                        role_name, role_oid, current_user_oid)));

        /*
         * Use is_member_of_role() NOT has_privs_of_role().
         *
         * has_privs_of_role(superuser, any_role) always returns true because
         * PostgreSQL superusers implicitly hold every privilege — this caused
         * every rule to fire for the postgres / superuser account even when
         * they had no explicit role membership.
         *
         * is_member_of_role() checks pg_auth_members directly and does NOT
         * grant a free pass to superusers, giving us accurate deny/allow lists.
         */
        if (OidIsValid(role_oid) && is_member_of_role(current_user_oid, role_oid))
        {
            ereport(DEBUG1,
                    (errmsg("pg_dataencrypt: user oid=%u IS member of role '%s'",
                            current_user_oid, role_name)));
            return true;
        }
    }

    return false;
}

/* -------------------------------------------------------------------------
 * Core masking decision: query pg_anon_rules via SPI.
 * Returns true  → column should be masked for this user.
 * Returns false → column should be shown as-is.
 * -------------------------------------------------------------------------
 */
static bool
should_mask_column(const char *schema_name, const char *table_name,
                   const char *col_name, Oid current_user_oid)
{
    bool        mask_result = false;
    int         check_rel;
    bool        is_null     = false;
    Datum       reg_val;
    Oid         argtypes[3] = {TEXTOID, TEXTOID, TEXTOID};
    Datum       values[3];
    int         ret;
    const char *query =
        "SELECT who_can_see, who_cannot_see FROM public.pg_anon_rules "
        "WHERE schema_name = $1 AND table_name = $2 AND column_name = $3 LIMIT 1";

    ereport(DEBUG1,
            (errmsg("pg_dataencrypt: should_mask_column called: schema=%s table=%s col=%s user_oid=%u",
                    schema_name ? schema_name : "(null)",
                    table_name  ? table_name  : "(null)",
                    col_name,
                    current_user_oid)));

    if (SPI_connect() != SPI_OK_CONNECT)
    {
        ereport(LOG,
                (errmsg("pg_dataencrypt: SPI_connect failed for column %s.%s.%s",
                        schema_name, table_name, col_name)));
        return false;
    }

    /*
     * Safety check: confirm pg_anon_rules actually exists.
     * to_regclass() returns NULL (not an error) when the table is absent.
     */
    check_rel = SPI_execute("SELECT to_regclass('public.pg_anon_rules')", true, 1);
    if (check_rel != SPI_OK_SELECT || SPI_processed == 0)
    {
        ereport(LOG,
                (errmsg("pg_dataencrypt: to_regclass check failed (ret=%d, processed=%lu) — extension not installed?",
                        check_rel, (unsigned long) SPI_processed)));
        SPI_finish();
        return false;
    }

    reg_val = SPI_getbinval(SPI_tuptable->vals[0], SPI_tuptable->tupdesc, 1, &is_null);
    if (is_null || !OidIsValid(DatumGetObjectId(reg_val)))
    {
        ereport(DEBUG1,
                (errmsg("pg_dataencrypt: pg_anon_rules table does not exist yet — skipping masking")));
        SPI_finish();
        return false;
    }

    /* Query the rules table */
    values[0] = CStringGetTextDatum(schema_name ? schema_name : "public");
    values[1] = CStringGetTextDatum(table_name  ? table_name  : "");
    values[2] = CStringGetTextDatum(col_name);

    ret = SPI_execute_with_args(query, 3, argtypes, values, NULL, true, 1);

    ereport(DEBUG1,
            (errmsg("pg_dataencrypt: SPI rule lookup for %s.%s.%s → ret=%d processed=%lu",
                    schema_name, table_name, col_name,
                    ret, (unsigned long) SPI_processed)));

    if (ret == SPI_OK_SELECT && SPI_processed > 0)
    {
        TupleDesc  tupdesc           = SPI_tuptable->tupdesc;
        HeapTuple  tuple             = SPI_tuptable->vals[0];
        bool       is_null_can_see;
        bool       is_null_cannot_see;
        Datum      can_see_datum;
        Datum      cannot_see_datum;

        can_see_datum    = SPI_getbinval(tuple, tupdesc, 1, &is_null_can_see);
        cannot_see_datum = SPI_getbinval(tuple, tupdesc, 2, &is_null_cannot_see);

        ereport(DEBUG1,
                (errmsg("pg_dataencrypt: rule found — who_can_see is%s null, who_cannot_see is%s null",
                        is_null_can_see    ? "" : " NOT",
                        is_null_cannot_see ? "" : " NOT")));

        if (!is_null_can_see)
        {
            bool in_allow_list = is_user_in_role_array(can_see_datum, current_user_oid);
            mask_result = !in_allow_list;
            ereport(LOG,
                    (errmsg("pg_dataencrypt: col %s.%s.%s — who_can_see check: in_allow_list=%s → mask=%s",
                            schema_name, table_name, col_name,
                            in_allow_list ? "true" : "false",
                            mask_result   ? "YES"  : "NO")));
        }
        else if (!is_null_cannot_see)
        {
            bool in_deny_list = is_user_in_role_array(cannot_see_datum, current_user_oid);
            mask_result = in_deny_list;
            ereport(LOG,
                    (errmsg("pg_dataencrypt: col %s.%s.%s — who_cannot_see check: in_deny_list=%s → mask=%s",
                            schema_name, table_name, col_name,
                            in_deny_list ? "true" : "false",
                            mask_result  ? "YES"  : "NO")));
        }
        else
        {
            ereport(LOG,
                    (errmsg("pg_dataencrypt: col %s.%s.%s — rule exists but both who_can_see and who_cannot_see are NULL → no masking",
                            schema_name, table_name, col_name)));
        }
    }
    else
    {
        ereport(DEBUG1,
                (errmsg("pg_dataencrypt: no rule found for %s.%s.%s — showing data unmasked",
                        schema_name, table_name, col_name)));
    }

    SPI_finish();
    return mask_result;
}

/* -------------------------------------------------------------------------
 * Masking helper: replace interior characters of a text value with '*'.
 * -------------------------------------------------------------------------
 */
static Datum
mask_text_datum(Datum original_datum)
{
    char *orig   = TextDatumGetCString(original_datum);
    int   len    = strlen(orig);
    char *masked;
    int   i;

    if (len <= 2)
        return CStringGetTextDatum("**");

    masked    = palloc(len + 1);
    masked[0] = orig[0];
    for (i = 1; i < len - 1; i++)
        masked[i] = '*';
    masked[len - 1] = orig[len - 1];
    masked[len]     = '\0';

    return CStringGetTextDatum(masked);
}

/* -------------------------------------------------------------------------
 * mask_slot: walk every output column of a tuple slot and apply masking.
 *
 * We iterate the *targetlist* (output columns the query requested) and use
 * var->varattno-1 as the slot index — NOT a physical attribute loop index.
 * This is correct for re-ordered or partial column selects.
 * -------------------------------------------------------------------------
 */
static void
mask_slot(TupleTableSlot *slot, TupleDesc tupdesc,
          List *targetlist, List *rtable, Oid current_user)
{
    ListCell *lc;

    /* Materialise all attribute values into the slot's tts_values array */
    slot_getallattrs(slot);

    foreach(lc, targetlist)
    {
        TargetEntry   *tle        = (TargetEntry *) lfirst(lc);
        Var           *var;
        RangeTblEntry *rte;
        const char    *table_name;
        const char    *schema_name;
        int            slot_idx;    /* 0-based index into tts_values */
        Form_pg_attribute attr;

        /* Skip junk (system) columns */
        if (tle->resjunk)
            continue;

        /* Only handle plain Var references — expressions are never masked */
        if (!IsA(tle->expr, Var))
        {
            ereport(DEBUG1,
                    (errmsg("pg_dataencrypt: output col '%s' is not a plain Var (resno=%d) — skipping",
                            tle->resname ? tle->resname : "?", tle->resno)));
            continue;
        }

        var = (Var *) tle->expr;

        /* varno 0 / INNER_VAR / OUTER_VAR / INDEX_VAR are synthetic */
        if (var->varno <= 0 || var->varno > list_length(rtable))
        {
            ereport(DEBUG1,
                    (errmsg("pg_dataencrypt: col '%s' has synthetic varno=%d — skipping",
                            tle->resname ? tle->resname : "?", var->varno)));
            continue;
        }

        rte = list_nth_node(RangeTblEntry, rtable, var->varno - 1);
        if (!rte || rte->rtekind != RTE_RELATION || !OidIsValid(rte->relid))
            continue;

        table_name  = get_rel_name(rte->relid);
        schema_name = get_namespace_name(get_rel_namespace(rte->relid));

        /*
         * slot_idx: tts_values is indexed by physical attribute number (attnum-1),
         * which for a plain Var equals var->varattno - 1.
         */
        slot_idx = var->varattno - 1;

        if (slot_idx < 0 || slot_idx >= tupdesc->natts)
        {
            ereport(DEBUG1,
                    (errmsg("pg_dataencrypt: slot_idx=%d out of range (natts=%d) for col '%s' — skipping",
                            slot_idx, tupdesc->natts,
                            tle->resname ? tle->resname : "?")));
            continue;
        }

        attr = TupleDescAttr(tupdesc, slot_idx);

        if (attr->attisdropped)
            continue;

        ereport(DEBUG1,
                (errmsg("pg_dataencrypt: evaluating %s.%s.%s for user_oid=%u (slot_idx=%d, typid=%u)",
                        schema_name, table_name, NameStr(attr->attname),
                        current_user, slot_idx, attr->atttypid)));

        if (!should_mask_column(schema_name, table_name,
                                NameStr(attr->attname), current_user))
            continue;

        /* Only TEXT columns are masked (extend here for more types) */
        if (attr->atttypid != TEXTOID)
        {
            ereport(LOG,
                    (errmsg("pg_dataencrypt: would mask %s.%s.%s but type oid=%u is not TEXT — skipping",
                            schema_name, table_name, NameStr(attr->attname),
                            attr->atttypid)));
            continue;
        }

        if (slot->tts_isnull[slot_idx])
        {
            ereport(DEBUG1,
                    (errmsg("pg_dataencrypt: %s.%s.%s is NULL — nothing to mask",
                            schema_name, table_name, NameStr(attr->attname))));
            continue;
        }

        ereport(LOG,
                (errmsg("pg_dataencrypt: MASKING column %s.%s.%s for user_oid=%u",
                        schema_name, table_name, NameStr(attr->attname),
                        current_user)));

        slot->tts_values[slot_idx] = mask_text_datum(slot->tts_values[slot_idx]);
        /* Mark slot as virtual so the new values are used when sent to client */
        ExecStoreVirtualTuple(slot);
    }
}

/* -------------------------------------------------------------------------
 * ExecutorRun hook
 *
 * Wraps queryDesc->dest with a MaskingDestReceiver so that mask_slot() is
 * called on every outgoing tuple before it is serialised and sent to the
 * client. The original dest is restored in PG_FINALLY so it is safe on error.
 * -------------------------------------------------------------------------
 */

/* Wrapper DestReceiver that applies masking before forwarding each tuple */
typedef struct
{
    DestReceiver base;          /* must be first */
    DestReceiver *wrapped;      /* original DestReceiver */
    TupleDesc    tupdesc;
    List        *targetlist;
    List        *rtable;
    Oid          current_user;
} MaskingDestReceiver;

static bool
masking_receiveSlot(TupleTableSlot *slot, DestReceiver *self)
{
    MaskingDestReceiver *mdr = (MaskingDestReceiver *) self;

    mask_slot(slot, mdr->tupdesc, mdr->targetlist, mdr->rtable, mdr->current_user);

    return mdr->wrapped->receiveSlot(slot, mdr->wrapped);
}

static void
masking_rStartup(DestReceiver *self, int operation, TupleDesc typeinfo)
{
    MaskingDestReceiver *mdr = (MaskingDestReceiver *) self;
    mdr->wrapped->rStartup(mdr->wrapped, operation, typeinfo);
}

static void
masking_rShutdown(DestReceiver *self)
{
    MaskingDestReceiver *mdr = (MaskingDestReceiver *) self;
    mdr->wrapped->rShutdown(mdr->wrapped);
}

static void
masking_rDestroy(DestReceiver *self)
{
    MaskingDestReceiver *mdr = (MaskingDestReceiver *) self;
    mdr->wrapped->rDestroy(mdr->wrapped);
    pfree(self);
}

static void
pg_dataencrypt_ExecutorRun(QueryDesc *queryDesc, ScanDirection direction, uint64 count)
{
    MaskingDestReceiver *mdr        = NULL;
    bool                 do_masking = false;

    /* Only intercept queries going to the remote client */
    if (queryDesc->dest != NULL && queryDesc->dest->mydest == DestRemote &&
        queryDesc->tupDesc  != NULL &&
        queryDesc->planstate != NULL)
    {
        do_masking = true;

        ereport(DEBUG1,
                (errmsg("pg_dataencrypt: intercepting ExecutorRun for remote query, user_oid=%u",
                        GetUserId())));

        /* Build and install the wrapping DestReceiver */
        mdr = (MaskingDestReceiver *) palloc0(sizeof(MaskingDestReceiver));
        mdr->base.receiveSlot = masking_receiveSlot;
        mdr->base.rStartup    = masking_rStartup;
        mdr->base.rShutdown   = masking_rShutdown;
        mdr->base.rDestroy    = masking_rDestroy;
        mdr->base.mydest      = queryDesc->dest->mydest;
        mdr->wrapped          = queryDesc->dest;
        mdr->tupdesc          = queryDesc->tupDesc;
        mdr->targetlist       = queryDesc->planstate->plan->targetlist;
        mdr->rtable           = queryDesc->estate ? queryDesc->estate->es_range_table : NIL;
        mdr->current_user     = GetUserId();

        queryDesc->dest = (DestReceiver *) mdr;
    }

    PG_TRY();
    {
        if (prev_ExecutorRun)
            prev_ExecutorRun(queryDesc, direction, count);
        else
            standard_ExecutorRun(queryDesc, direction, count);
    }
    PG_FINALLY();
    {
        /* Restore the original DestReceiver regardless of success/error */
        if (do_masking && mdr != NULL)
            queryDesc->dest = mdr->wrapped;
    }
    PG_END_TRY();
}

static void
pg_dataencrypt_ExecutorFinish(QueryDesc *queryDesc)
{
    if (prev_ExecutorFinish)
        prev_ExecutorFinish(queryDesc);
    else
        standard_ExecutorFinish(queryDesc);
}

/* -------------------------------------------------------------------------
 * _PG_init / _PG_fini
 * -------------------------------------------------------------------------
 */
void
_PG_init(void)
{
    prev_ExecutorRun     = ExecutorRun_hook;
    ExecutorRun_hook     = pg_dataencrypt_ExecutorRun;
    prev_ExecutorFinish  = ExecutorFinish_hook;
    ExecutorFinish_hook  = pg_dataencrypt_ExecutorFinish;

    ereport(LOG,
            (errmsg("pg_dataencrypt: loaded — ExecutorRun hook installed")));
}

void
_PG_fini(void)
{
    ExecutorRun_hook    = prev_ExecutorRun;
    ExecutorFinish_hook = prev_ExecutorFinish;

    ereport(LOG,
            (errmsg("pg_dataencrypt: unloaded — ExecutorRun hook removed")));
}
