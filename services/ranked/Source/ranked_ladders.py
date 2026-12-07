"""Route verified assignments to the ledger for their format."""
from live_bridge import checked_assignment

def select(assignment):
    roster=checked_assignment(assignment)['roster']
    if roster['mode']=='ranked_2v2':
        import duos_ledger
        return duos_ledger,'elo-2v2.sqlite3'
    import live_ledger
    return live_ledger,'elo.sqlite3'
