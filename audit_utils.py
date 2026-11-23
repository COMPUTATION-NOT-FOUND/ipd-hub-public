"""
Audit Logging Utilities

Provides structured audit event logging for security-sensitive actions.
Events are logged to application logger and optionally to Firestore.
"""

import logging
import json
import os
import threading
from datetime import datetime
from typing import Optional
from firebase_admin import firestore

logger = logging.getLogger(__name__)

# Audit retention configuration
AUDIT_EVENTS_MAX_DOCS = int(os.getenv('AUDIT_EVENTS_MAX_DOCS', '2000'))
AUDIT_EVENTS_CLEANUP_BATCH = int(os.getenv('AUDIT_EVENTS_CLEANUP_BATCH', '100'))
AUDIT_EVENTS_CLEANUP_EVERY_N_WRITES = int(os.getenv('AUDIT_EVENTS_CLEANUP_EVERY_N_WRITES', '25'))

# Module-level write counter (protected by lock for thread safety)
_audit_write_counter = 0
_audit_counter_lock = threading.Lock()


def _cleanup_old_audit_events():
    """
    Enforce audit_events retention cap by deleting oldest events.
    
    This function:
    1. Queries the newest AUDIT_EVENTS_MAX_DOCS events
    2. If we have reached the cap, finds the cutoff timestamp
    3. Deletes all events older than the cutoff in batches
    
    This function should never raise exceptions - all errors are logged.
    """
    try:
        from firebase_config import db
        
        # Query newest max_docs events ordered by timestamp descending
        newest_docs_query = (
            db.collection('audit_events')
            .order_by('timestamp', direction=firestore.Query.DESCENDING)
            .limit(AUDIT_EVENTS_MAX_DOCS)
        )
        
        newest_docs = list(newest_docs_query.stream())
        
        # If we haven't reached the cap yet, no cleanup needed
        if len(newest_docs) < AUDIT_EVENTS_MAX_DOCS:
            return
        
        # Get the cutoff timestamp (oldest doc we want to keep)
        cutoff_doc = newest_docs[-1]
        cutoff_timestamp = cutoff_doc.to_dict().get('timestamp')
        
        if not cutoff_timestamp:
            logger.warning("Cutoff document has no timestamp, skipping cleanup")
            return
        
        # Query all documents older than cutoff
        old_docs_query = db.collection('audit_events').where('timestamp', '<', cutoff_timestamp)
        old_docs = list(old_docs_query.stream())
        
        if not old_docs:
            return
        
        # Delete old documents in batches
        deleted_count = 0
        batch = db.batch()
        batch_count = 0
        
        for doc in old_docs:
            batch.delete(doc.reference)
            batch_count += 1
            
            # Commit when batch is full or at end of list
            if batch_count >= AUDIT_EVENTS_CLEANUP_BATCH:
                batch.commit()
                deleted_count += batch_count
                batch = db.batch()
                batch_count = 0
        
        # Commit remaining deletes
        if batch_count > 0:
            batch.commit()
            deleted_count += batch_count
        
        logger.info(f"Audit retention cleanup: deleted {deleted_count} old events (cap: {AUDIT_EVENTS_MAX_DOCS})")
        
    except Exception as e:
        # Never fail the main request - just log the error
        logger.error(f"Audit retention cleanup failed: {e}")


def log_audit_event(
    action: str,
    actor_uid: Optional[str] = None,
    actor_email: Optional[str] = None,
    actor_role: Optional[str] = None,
    target_uid: Optional[str] = None,
    target_email: Optional[str] = None,
    remote_ip: Optional[str] = None,
    user_agent: Optional[str] = None,
    success: bool = True,
    error: Optional[str] = None,
    metadata: Optional[dict] = None,
    store_in_firestore: bool = True
) -> None:
    """
    Log a structured audit event with actor, target, and context information.
    
    Args:
        action: The action being audited (e.g., 'signup_request_created', 'user_approved', 'auth_verify_success')
        actor_uid: UID of the user performing the action (None for unauthenticated actions)
        actor_email: Email of the actor
        actor_role: Role of the actor (admin, user, etc.)
        target_uid: UID of the user being acted upon (if applicable)
        target_email: Email of the target user
        remote_ip: IP address of the request
        user_agent: User agent string of the request
        success: Whether the action succeeded
        error: Error message if action failed
        metadata: Additional context-specific metadata (dict)
        store_in_firestore: Whether to persist to Firestore audit_events collection
    
    Example:
        log_audit_event(
            action='user_approved',
            actor_uid='admin-123',
            actor_email='admin@example.com',
            actor_role='admin',
            target_uid='user-456',
            target_email='newuser@example.com',
            remote_ip='192.168.1.100',
            user_agent='Mozilla/5.0...',
            success=True,
            metadata={'request_id': 'signup-789'}
        )
    """
    # Build structured event
    event = {
        'timestamp': datetime.utcnow().isoformat() + 'Z',
        'action': action,
        'success': success,
        'actor': {
            'uid': actor_uid,
            'email': actor_email,
            'role': actor_role
        },
        'target': {
            'uid': target_uid,
            'email': target_email
        },
        'context': {
            'remote_ip': remote_ip,
            'user_agent': user_agent
        }
    }
    
    if error:
        event['error'] = error
    
    if metadata:
        event['metadata'] = metadata
    
    # Log to application logger as structured JSON
    logger.info(f"AUDIT_EVENT: {json.dumps(event)}")
    
    # Optionally persist to Firestore
    if store_in_firestore:
        try:
            from firebase_config import db
            db.collection('audit_events').add({
                **event,
                'timestamp': firestore.SERVER_TIMESTAMP  # Use Firestore server timestamp
            })
            
            # Increment write counter and trigger cleanup if needed (thread-safe)
            global _audit_write_counter
            with _audit_counter_lock:
                _audit_write_counter += 1
                should_cleanup = _audit_write_counter >= AUDIT_EVENTS_CLEANUP_EVERY_N_WRITES
                if should_cleanup:
                    _audit_write_counter = 0

            if should_cleanup:
                _cleanup_old_audit_events()
                
        except Exception as e:
            # Don't fail the request if audit storage fails
            logger.error(f"Failed to store audit event in Firestore: {e}")


def get_request_context(request) -> dict:
    """
    Extract common audit context from Flask request object.
    
    Args:
        request: Flask request object
    
    Returns:
        Dict with remote_ip and user_agent
    """
    return {
        'remote_ip': request.remote_addr,
        'user_agent': request.headers.get('User-Agent', 'Unknown')
    }
