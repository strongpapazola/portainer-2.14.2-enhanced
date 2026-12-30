import moment from 'moment';

export default class AuditController {
  /* @ngInject */
  constructor($http, $state, Authentication, Notifications, FileSaver) {
    Object.assign(this, { $http, $state, Authentication, Notifications, FileSaver });
    this.auth = $state.current.name === 'portainer.authLogs';
    this.type = this.auth ? 'auth' : 'activity';
    this.title = this.auth ? 'Authentication logs' : 'Activity logs';
    this.page = 1;
    this.limit = 25;
    this.result = '';
    this.keyword = '';
    this.events = [];
    this.total = 0;
    this.request = 0;
    this.today = moment().format('YYYY-MM-DD');
    this.retentionDays = 7;
  }

  $onInit() {
    if (!this.Authentication.isAdmin()) {
      return this.$state.go('portainer.home');
    }
    return this.load();
  }

  params() {
    return {
      type: this.type,
      keyword: this.keyword,
      result: this.result,
      from: this.from && moment(this.from).startOf('day').unix(),
      to: this.to && moment(this.to).endOf('day').unix(),
    };
  }

  load(page = 1) {
    const request = ++this.request;
    this.page = page;
    this.loading = true;
    this.failed = false;
    return this.$http
      .get('api/audit/logs', { params: { ...this.params(), page, limit: this.limit }, cache: false })
      .then(({ data }) => {
        if (request === this.request) {
          this.events = data.logs;
          this.total = data.totalCount;
          this.retentionDays = data.retentionDays || 7;
          this.earliest = moment().subtract(this.retentionDays, 'days').format('YYYY-MM-DD');
          this.loki = data.loki;
        }
      })
      .catch((err) => {
        if (request === this.request) {
          this.failed = true;
          this.events = [];
          this.total = 0;
          this.Notifications.error('Failure', err, 'Unable to load audit events');
        }
      })
      .finally(() => {
        if (request === this.request) {
          this.loading = false;
        }
      });
  }

  exportCSV() {
    this.exporting = true;
    return this.$http
      .get('api/audit/logs', { params: { ...this.params(), format: 'csv' }, cache: false, responseType: 'blob' })
      .then(({ data }) => this.FileSaver.saveAs(data, this.type + '-logs.csv'))
      .catch((err) => this.Notifications.error('Failure', err, 'Unable to export audit events'))
      .finally(() => {
        this.exporting = false;
      });
  }
}
