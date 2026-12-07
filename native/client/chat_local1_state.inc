/* Shared declarations only: native implementation follows CD4's display. */
static volatile DWORD g_cl_state; /* 0 idle, 1 pending, 2 editing, 3 release, 4 publishing */
static DWORD g_cl_installed;
static DWORD g_cl_mi_owner;
static void cl_check_open(void);
static void cl_pump(int ready);
static void cl_surface_destroy(void);
static int cl_message(void *message);
static void cl_install(void);
static int cl_mi_request(DWORD owner,DWORD team);
/* Copy/format the same bounded history used by the gameplay overlay. */
static void cl_history_page(WORD *text,DWORD *page,DWORD *pages,DWORD *connection);

static DWORD g_cv_ready;
static void cv_update(void);
static void cv_draw(DWORD context,float width,float height);
static void cv_destroy(void);

static DWORD cn_local_side(void);

static void ui15_frame(void);
